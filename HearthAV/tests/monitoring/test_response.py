#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Automatic actions tested against disposable user files. No real process signals."""
from contextlib import contextmanager, nullcontext
import io
from pathlib import Path
import signal
import os
import sqlite3
import tempfile
import sys
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import response as r
import preferences as p
import vault
import scanner
import events
import guard
import monitor
import notify


class ResponseFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        state = home / ".local/state/hearthav"
        self.path = home / "Downloads" / "fixture"
        self.path.parent.mkdir()
        self.path.write_bytes(b"inert")
        self.path.chmod(0o600)
        self.config = p.DEFAULTS | {"auto_quarantine": True}
        for mod, k, v in [
            (events, "STATE", state),
            (scanner, "STATE", state),
            (p, "STATE", state),
            (vault, "STATE", state),
            (vault, "VAULT", state / "quarantine"),
            (vault, "HOME", home),
            (scanner, "HOME", home),
            (guard, "health", lambda: dict(healthy=True, unit_checks_pending=False)),
        ]:
            mock = patch.object(mod, k, v)
            mock.start()
            self.addCleanup(mock.stop)
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.rule = "ClamAV · Test.Inert"
        self.engine = SimpleNamespace(
            info={"db_time": time.time()}, scan=lambda fd: ("match", self.rule)
        )
        self.sha = scanner.hashlib.sha256(b"inert").hexdigest()
        p.save(self.config, self.log)
        self.log.emit("match", self.path, self.rule, self.sha)


class CachedResponse(ResponseFixture):
    def test_cached_coverage_cannot_replace_independent_verification(self):
        cache = monitor.ProbeCache()
        worker = monitor.Scans(None, self.log.emit, probe_cache=cache)
        worker.settings = self.config
        worker.responder = self.log
        tag = scanner.stamp(self.path.stat())
        cache.put(self.path, tag, (), ("partial",), data=b"inert")
        with patch.object(r, "request", wraps=r.request) as request:
            worker.check(self.path, self.engine)
            request.assert_not_called()
        self.assertEqual(worker.counts["match"], 1)
        self.assertEqual(worker.counts["unknown"], 1)
        self.assertEqual(self.path.read_bytes(), b"inert")

        cache.put(self.path, tag, (), data=b"inert")
        worker.check(self.path, self.engine)
        self.assertGreater(worker.request_id, 0)
        with patch.object(monitor.hearthprobe, "inspect_fd", side_effect=ValueError("partial")) as probe:
            with self.assertRaisesRegex(ValueError, "Independent scan"):
                r.handle(self.log, self.engine, worker.request_id)
            probe.assert_called_once()
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertEqual(r.pending(self.log, r.LIMIT), [worker.request_id])
        r.handle(self.log, self.engine, worker.request_id)
        self.assertFalse(self.path.exists())
        key, info = next(vault.items())
        self.assertEqual(info["sha"], self.sha)
        vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertTrue(self.log.integrity()["valid"])


class Responses(ResponseFixture):
    def setUp(self):
        ResponseFixture.setUp(self)
        self.ident = r.request(self.log, self.path, self.sha, self.rule, self.config,
                               scan_tag=scanner.stamp(self.path.stat()))
        self.assertGreater(self.ident, 0)

    def live_check(self):
        worker = monitor.Scans(None, self.log.emit)
        worker.settings = self.config
        worker.responder = self.log
        worker.check(self.path, self.engine)
        return worker.request_id

    def test_prior_unclaimed_match_gets_a_new_wakeup_after_newer_request(self):
        earlier = self.path.with_name("earlier")
        later = self.path.with_name("later")
        for path in (earlier, later):
            path.write_bytes(b"inert")
            path.chmod(0o600)
            self.log.emit("match", path, self.rule, self.sha)
        self.path = later
        cursor = self.live_check()
        self.assertGreater(cursor, self.ident)
        for ident in r.pending(self.log, r.LIMIT):
            r.handle(self.log, self.engine, ident)
        self.assertFalse(r.pending(self.log, r.LIMIT))
        self.path = earlier
        self.assertFalse(r.request(self.log, earlier, self.sha, self.rule, self.config))
        self.assertFalse(r.pending(self.log, r.LIMIT))
        current = self.live_check()
        self.assertGreater(current, cursor)
        self.assertFalse(self.live_check())
        self.assertEqual(r.pending(self.log, r.LIMIT), [current])
        r.handle(self.log, self.engine, current)
        self.assertTrue(self.log.integrity()["valid"])
        self.assertFalse(earlier.exists())
        self.assertEqual(len(list(vault.items())), 3)

    def test_publication_cannot_retreat_after_out_of_order_completions(self):
        worker = monitor.Scans(None, self.log.emit)
        worker.settings = self.config
        worker.responder = self.log
        with patch.object(r, "request", side_effect=(7, 4, 0, 10)):
            for expected in (7, 7, 7, 10):
                worker.check(self.path, self.engine)
                self.assertEqual(worker.request_id, expected)

    def test_expired_match_needs_a_new_live_scan(self):
        later = self.log.recent()[0][0] + r.TTL + 1
        with patch.object(time, "time", return_value=later):
            self.assertFalse(r.request(self.log, self.path, self.sha, self.rule, self.config))
            self.assertEqual(r.pending(self.log, r.LIMIT), [])
            self.log.emit("match", self.path, self.rule, self.sha)
            self.assertEqual(len(self.log.recent()), 1)  # Manual duplicates still coalesce.
            renewed = self.live_check()
            self.assertGreater(renewed, self.ident)
            self.assertEqual(r.pending(self.log, r.LIMIT), [renewed])
            self.assertFalse(self.live_check())
            self.assertEqual(len(self.log.recent()), 2)
            r.handle(self.log, self.engine, renewed)
        self.assertFalse(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_quarantined_download_reappears_at_same_path(self):
        r.handle(self.log, self.engine, self.ident)
        self.path.write_bytes(b"inert")
        self.path.chmod(0o600)
        renewed = self.live_check()
        self.assertGreater(renewed, self.ident)
        self.assertFalse(self.live_check())
        self.assertEqual(len(self.log.recent()), 2)
        r.handle(self.log, self.engine, renewed)
        self.assertEqual(len(list(vault.items())), 2)
        self.assertTrue(self.log.integrity()["valid"])

    def test_unseen_and_repeated_notifications(self):
        later = self.log.recent()[0][0] + r.TTL + 1
        with patch.object(notify, "STATE", events.STATE), patch.object(notify, "send", return_value=True) as send:
            cursor = {}
            notify.findings(cursor)
            self.assertEqual(send.call_count, 1)
            self.assertTrue(send.call_args.args[0])
            self.assertFalse(self.live_check())
            notify.findings(cursor)
            self.assertEqual(send.call_count, 1)
            with patch.object(time, "time", return_value=later):
                self.assertGreater(self.live_check(), self.ident)
            notify.findings(cursor)
            self.assertEqual(send.call_count, 2)
            self.assertTrue(send.call_args.args[0])
            notify.findings({})
            self.assertEqual(send.call_count, 3)  # One notice even if both are unseen.

    def test_renewal_requires_current_binding_and_journal(self):
        old = scanner.stamp(self.path.stat())
        self.path.chmod(0o400)
        later = self.log.recent()[0][0] + r.TTL + 1
        with patch.object(time, "time", return_value=later):
            self.assertFalse(r.request(self.log, self.path, self.sha, self.rule, self.config, scan_tag=old))
            with self.log.db as db:
                db.execute("UPDATE activity SET data='{}' WHERE action='response_requested'")
            self.assertFalse(self.live_check())
            self.assertEqual(len(self.log.recent()), 1)
            self.assertFalse(self.log.integrity()["valid"])

    def test_renewal_respects_rejections_approvals_and_budget(self):
        r.handle(self.log, self.engine, self.ident)
        self.path.write_bytes(b"inert")
        self.path.chmod(0o600)
        with patch.object(r, "LIMIT", 1):
            self.assertFalse(self.live_check())
            self.assertEqual(len(self.log.recent()), 1)
        row = self.log.recent(with_ids=True)[0]
        self.log.decide(row[5], row[6]["review_token"], True)
        self.assertFalse(self.live_check())
        self.assertFalse(self.log.recent())
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_user_private_group_download_and_shared_file_rejections(self):
        self.path.chmod(0o664)
        account = SimpleNamespace(pw_name="fixture", pw_uid=os.getuid(), pw_gid=self.path.stat().st_gid)
        group = SimpleNamespace(gr_name="fixture", gr_mem=[])
        with patch.object(r.grp, "getgrgid", return_value=group), \
             patch.object(r.pwd, "getpwuid", return_value=account), \
             patch.object(r.pwd, "getpwall", return_value=[account]) as users:
            group.gr_mem.append("someone")
            with self.assertRaises(ValueError):
                r.binding(self.path, self.sha)
            group.gr_mem.clear()
            users.return_value.append(SimpleNamespace(pw_uid=123, pw_gid=account.pw_gid))
            with self.assertRaises(ValueError):
                r.binding(self.path, self.sha)
            users.return_value.pop()
            with patch.object(os, "getxattr", return_value=b"acl"), self.assertRaises(ValueError):
                r.binding(self.path, self.sha)
            self.path.chmod(0o666)
            with self.assertRaises(ValueError):
                r.binding(self.path, self.sha)
            self.path.chmod(0o664)
            r.handle(self.log, self.engine, self.ident)
        key, info = next(vault.items())
        self.assertEqual(info["mode"], 0o664)
        vault.restore(key)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o664)

    def test_proof_survives_failed_final_audit_commit(self):
        add = r.ledger.add
        def fail(db, action, *args, **kwargs):
            add(db, action, *args, **kwargs)
            if action in ("quarantined", "quarantine_failed"):
                raise sqlite3.OperationalError("simulated failure")
        with patch.object(r.ledger, "add", side_effect=fail), self.assertRaisesRegex(RuntimeError, "moved to quarantine"):
            vault.isolate(self.path, self.sha)
        self.assertFalse(self.path.exists())
        key, _ = next(vault.items())
        self.assertTrue(self.log.integrity()["valid"])
        vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertFalse((vault.VAULT / key).exists())

    def test_interruption_after_rename_before_chmod(self):
        with patch.object(os, "fchmod", side_effect=OSError()), self.assertRaises(OSError):
            vault.isolate(self.path, self.sha)
        key, _ = next(vault.items())
        self.assertFalse(self.path.exists())
        vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertTrue(self.log.integrity()["valid"])

    def test_refused_move_cleans_prepared_proof_and_metadata(self):
        with patch.object(vault, "move_once", side_effect=OSError()), self.assertRaises(OSError):
            vault.isolate(self.path, self.sha)
        self.assertFalse(list(vault.VAULT.iterdir()))
        self.assertEqual(self.log.db.execute("SELECT count(*) FROM vault_proofs").fetchone()[0], 0)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertTrue(self.log.integrity()["valid"])

    def test_interrupted_scan_is_retryable_only_until_action(self):
        with patch.object(scanner, "inspect_file", side_effect=InterruptedError("stall")):
            with self.assertRaises(InterruptedError):
                r.handle(self.log, self.engine, self.ident)
        self.assertEqual(r.pending(self.log, r.LIMIT), [self.ident])
        r.handle(self.log, self.engine, self.ident)
        self.assertEqual(r.pending(self.log, r.LIMIT), [])

    def test_quarantine_and_restore(self):
        r.handle(self.log, self.engine, self.ident)
        self.assertFalse(self.path.exists())
        key, info = next(vault.items())
        self.assertRegex(key, r"^[0-9a-f]{32}$")
        self.assertEqual(info["sha"], self.sha)
        vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertTrue(self.log.integrity()["valid"])
        self.assertFalse(r.request(self.log, self.path, self.sha, self.rule, self.config))
        self.assertFalse(self.live_check())  # Same device and inode within the original window.

    def test_restore_accepts_old_uuid_and_unrestricted_random_hex_identifiers(self):
        for key in ("2c8decda7c474c60b54c89cedbbc7c2a", "80cdaf55ef9102145d717b76aff67210"):
            with self.subTest(key=key):
                with patch.object(vault.secrets, "token_hex", return_value=key) as token:
                    self.assertEqual(vault.isolate(self.path, self.sha), key)
                    token.assert_called_once_with(16)
                self.assertEqual(vault.restore(key), self.path)
                self.assertEqual(self.path.read_bytes(), b"inert")
                self.assertTrue(self.log.integrity()["valid"])

    def test_no_move_if_a_random_identifier_cannot_be_generated(self):
        with patch.object(vault.secrets, "token_hex", side_effect=OSError("no entropy")):
            with self.assertRaisesRegex(OSError, "no entropy"):
                r.handle(self.log, self.engine, self.ident)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertEqual(list(vault.items()), [])
        self.assertTrue(self.log.integrity()["valid"])

    def test_request_during_independent_engine_load(self):
        extra = self.path.with_name("second")
        extra.write_bytes(b"inert")
        extra.chmod(0o600)

        def arriving(*_args):
            self.log.emit("match", extra, self.rule, self.sha)
            self.assertGreater(r.request(self.log, extra, self.sha, self.rule, self.config), 0)
            return self.engine

        with patch.object(scanner, "Engine") as worker:
            worker.return_value.__enter__.side_effect = arriving
            self.assertEqual(r.run(), 0)
            worker.assert_called_once()
        self.assertFalse(extra.exists() or self.path.exists())
        self.assertEqual(len(list(vault.items())), 2)
        self.assertTrue(self.log.integrity()["valid"])

    def test_localized_folder_quarantine(self):
        home = scanner.HOME
        config = home/".config/user-dirs.dirs"
        config.parent.mkdir()
        config.write_text('XDG_DOWNLOAD_DIR="$HOME/Téléchargements"\n')
        config.chmod(0o600)
        with self.assertRaises(ValueError):
            r.handle(self.log, self.engine, self.ident)
        p.save({}, self.log, reset=True)
        p.save(self.config, self.log)
        path = home/"Téléchargements"/"test"
        path.parent.mkdir()
        path.write_bytes(b"inert")
        path.chmod(0o600)
        self.log.emit("match", path, self.rule, self.sha)
        ident = r.request(self.log, path, self.sha, self.rule, self.config)
        r.handle(self.log, self.engine, ident)
        self.assertFalse(path.exists())
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_policy_disabled(self):
        p.save({"auto_quarantine": False}, self.log)
        with self.assertRaises(ValueError):
            r.handle(self.log, self.engine, self.ident)
        self.assertTrue(self.path.exists())

    def test_safe_decision(self):
        row = self.log.recent(with_ids=True)[0]
        self.log.decide(row[5], row[6]["review_token"], True)
        with self.assertRaises(ValueError):
            r.handle(self.log, self.engine, self.ident)
        self.assertTrue(self.path.exists())

    def test_changed_and_hardlinked(self):
        with self.assertRaises(ValueError):
            os.link(self.path, self.path.parent / "other")
            r.handle(self.log, self.engine, self.ident)
        self.path.write_bytes(b"new")
        with self.assertRaises(ValueError):
            r.handle(self.log, self.engine, self.ident)
        self.assertTrue(self.path.exists())

    def test_rescan_and_stale(self):
        self.engine.scan = lambda fd: None
        with self.assertRaises(ValueError):
            r.handle(self.log, self.engine, self.ident)
        self.engine.info["db_time"] = 0
        with self.assertRaises(ValueError):
            r.handle(self.log, self.engine, self.ident)
        self.assertTrue(self.path.exists())

    def test_narrow_scope(self):
        self.assertFalse(r.eligible(self.path.with_suffix(".zip"), self.sha, self.rule))
        self.assertFalse(r.eligible(self.path.parent.parent / "other", self.sha, self.rule))
        self.assertFalse(r.eligible(self.path, self.sha, "ClamAV · Heuristics.Test"))
        self.assertFalse(r.eligible(self.path, self.sha, "ClamAV · PUA.Test"))
        self.assertFalse(r.eligible(self.path, self.sha, "Novelty"))
        with self.assertRaises(ValueError):
            vault.isolate(self.path, self.sha, actor="automatic")

    def test_pause_ignores_non_native(self):
        self.config.update(pause_process=True, auto_quarantine=False)
        p.save(self.config, self.log)
        with self.log.db:
            self.log.db.execute("UPDATE responses SET policy=?", (r.ledger.digest(self.config),))
        with patch.object(r, "pause_matching") as pause:
            r.handle(self.log, self.engine, self.ident)
            pause.assert_not_called()
        self.assertTrue(self.path.exists())

    def test_incomplete_independent_result_prevents_actions(self):
        path, ident = self.queue_native(True)
        sha = scanner.hashlib.sha256(path.read_bytes()).hexdigest()
        for gap in (("error", "I/O"), ("limit", "limit"), ("review", "Result / incomplete: coverage")):
            hits = [("match", self.rule), gap]
            with self.subTest(gap=gap), patch.object(scanner, "inspect_file",
                     return_value=(hits, sha, scanner.stamp(path.stat()))), \
                 patch.object(r, "pause_matching", return_value=nullcontext(0)) as pause, \
                 self.assertRaisesRegex(ValueError, "Independent scan"):
                r.handle(self.log, self.engine, ident)
            pause.assert_not_called()
            self.assertTrue(path.exists())
        self.assertEqual(r.pending(self.log, r.LIMIT), [ident])

    def test_expiry_during_verification_and_vault_preparation(self):
        original = r.confirm
        for failure_at in (1, 2):
            count = 0
            self.engine.info["db_time"] = time.time()

            def expire(*args):
                nonlocal count
                original(*args)
                count += 1
                if count == failure_at:
                    self.engine.info["db_time"] = 0

            with self.subTest(failure_at=failure_at), patch.object(r, "confirm", side_effect=expire), \
                 self.assertRaisesRegex(ValueError, "Stale definitions"):
                r.handle(self.log, self.engine, self.ident)
            self.assertEqual(count, failure_at)
            self.assertTrue(self.path.exists())
            self.assertEqual(list(vault.items()), [])
            self.assertTrue(self.log.integrity()["valid"])

    @contextmanager
    def fake_images(self, count=1, fail_resume=False):
        sent = []
        control = io.BytesIO()
        procs = [SimpleNamespace(name=str(10_000_000 + i)) for i in range(count)]

        def send(fd, sig):
            sent.append((fd, sig))
            if fail_resume and sig == signal.SIGCONT and fd == sent[0][0]:
                raise PermissionError("mock resume failure")

        with patch.object(Path, "iterdir", return_value=procs), \
             patch.object(r, "same_image", return_value=True), \
             patch.object(r, "eligible_image", return_value=True), \
             patch.object(os, "pidfd_open", side_effect=lambda pid: os.open("/dev/null", os.O_RDONLY), create=True), \
             patch.object(r, "watchdog", return_value=nullcontext(control)), \
             patch.object(signal, "pidfd_send_signal", side_effect=send, create=True), \
             patch.object(time, "sleep") as wait:
            yield sent, control, wait

    def queue_native(self, quarantine):
        path = self.path.with_name("fixture.elf")
        data = b"\x7fELF" + b"\x00" * 60
        path.write_bytes(data)
        path.chmod(0o600)
        sha = scanner.hashlib.sha256(data).hexdigest()
        self.config.update(pause_process=True, auto_quarantine=quarantine)
        p.save(self.config, self.log)
        with self.log.db:
            self.log.db.execute("UPDATE responses SET claimed=1 WHERE event_id=?", (self.ident,))
        self.log.emit("match", path, self.rule, sha)
        ident = r.request(self.log, path, sha, self.rule, self.config, scan_tag=scanner.stamp(path.stat()))
        self.assertGreater(ident, 0)
        return path, ident

    def actions(self):
        return [row[0] for row in self.log.db.execute("SELECT action FROM activity ORDER BY seq")]

    def lose_privacy_at(self, stage):
        add = r.ledger.add

        def interrupt(db, action, *args, **kwargs):
            add(db, action, *args, **kwargs)
            if action == stage:
                events.STATE.chmod(0o755)

        return patch.object(r.ledger, "add", side_effect=interrupt)

    def test_history_change_during_request_preserves_previous_queue(self):
        other = self.path.with_name("other")
        other.write_bytes(self.path.read_bytes())
        self.log.emit("match", other, self.rule, self.sha)
        previous = self.log.integrity()
        with self.lose_privacy_at("response_requested"), self.assertRaisesRegex(ValueError, "integrity"):
            r.request(self.log, other, self.sha, self.rule, self.config, scan_tag=scanner.stamp(other.stat()))
        self.assertFalse(self.log.trust_approvals)
        events.STATE.chmod(0o700)
        self.assertEqual(self.log.integrity(), previous)
        self.assertEqual(r.pending(self.log, r.LIMIT), [self.ident])

    def check_interrupted_claim(self, quarantine):
        path, ident = self.queue_native(quarantine)
        with self.lose_privacy_at("pause_requested"), self.fake_images() as (signals, _, _), \
             self.assertRaisesRegex(ValueError, "integrity"):
            r.handle(self.log, self.engine, ident)
        self.assertEqual(signals, [])
        self.assertNotIn("pause_requested", self.actions())
        self.assertTrue(path.exists())
        self.assertFalse(vault.VAULT.exists())
        self.assertFalse(self.log.trust_approvals)
        events.STATE.chmod(0o700)
        self.assertEqual(r.pending(self.log, r.LIMIT), [ident])

    def test_history_change_before_pause_only_claim(self):
        self.check_interrupted_claim(False)

    def test_history_change_before_combined_claim(self):
        self.check_interrupted_claim(True)

    def check_brief_pause(self, quarantine):
        path, ident = self.queue_native(quarantine)
        with self.fake_images() as (sent, control, wait):
            self.assertEqual(r.drain(self.log, self.engine, [ident]), 0)
        self.assertEqual(sent, [(sent[0][0], signal.SIGSTOP), (sent[0][0], signal.SIGCONT)])
        wait.assert_called_once()
        self.assertLessEqual(wait.call_args.args[0], r.PAUSE)
        self.assertTrue(control.getvalue().endswith(r.resume.DONE))
        self.assertEqual(path.exists(), not quarantine)
        self.assertIn("pause_resumed", self.actions())
        self.assertNotIn("pause_retained", self.actions())
        self.assertTrue(self.log.integrity()["valid"])

    def test_queue_resumes_after_quarantine(self):
        self.check_brief_pause(True)

    def test_queue_resumes_after_pause_only(self):
        self.check_brief_pause(False)

    def test_missing_atomic_move_api_skips_combined_job_without_a_pause(self):
        path, ident = self.queue_native(True)
        with self.fake_images() as (signals, _, _), patch.object(vault.ctypes, "CDLL", return_value=object()):
            self.assertEqual(r.drain(self.log, self.engine, [ident]), 2)
        self.assertEqual(signals, [])
        self.assertTrue(path.exists())
        self.assertIn("response_skipped", self.actions())
        self.assertIn("pause_skipped", self.actions())
        self.assertIsNone(self.log.db.execute("SELECT 1 FROM vault_proofs").fetchone())
        self.assertTrue(self.log.integrity()["valid"])

    def test_failed_move_resumes_immediately(self):
        path, ident = self.queue_native(True)
        with self.fake_images() as (sent, control, wait), patch.object(vault, "move_once", side_effect=OSError):
            self.assertEqual(r.drain(self.log, self.engine, [ident]), 2)
        wait.assert_not_called()
        self.assertEqual(sent, [(sent[0][0], signal.SIGSTOP), (sent[0][0], signal.SIGCONT)])
        self.assertTrue(control.getvalue().endswith(r.resume.DONE))
        self.assertIn("pause_resumed", self.actions())
        self.assertTrue(path.exists())

    def test_resume_failure_keeps_rescue_armed_and_tries_all_targets(self):
        _, ident = self.queue_native(False)
        with self.fake_images(2, fail_resume=True) as (sent, control, _):
            self.assertEqual(r.drain(self.log, self.engine, [ident]), 2)
        first, second = sent[0][0], sent[1][0]
        self.assertEqual(sent, [(first, signal.SIGSTOP), (second, signal.SIGSTOP),
                                (first, signal.SIGCONT), (second, signal.SIGCONT)])
        self.assertEqual(control.getvalue(), b"\x00\x01")
        self.assertIn("pause_unconfirmed", self.actions())
        self.assertNotIn("pause_resumed", self.actions())
        self.assertTrue(self.log.integrity()["valid"])

    def test_is_eligible_for_root_is_pure_and_unavailable_root_fails_closed(self):
        root = self.path.parent
        self.assertTrue(r.is_eligible_for_root(self.path, self.sha, self.rule, root))
        self.assertFalse(r.is_eligible_for_root(self.path, self.sha, self.rule, None))
        self.assertFalse(r.is_eligible_for_root(self.path, self.sha, self.rule, Path("relative/Downloads")))
        self.assertFalse(r.is_eligible_for_root(Path("relative/file"), self.sha, self.rule, root))
        self.assertFalse(r.is_eligible_for_root(root / "sub" / ".." / "fixture", self.sha, self.rule, root))
        self.assertFalse(r.is_eligible_for_root(root / "archive.ZIP", self.sha, self.rule, root))
        self.assertFalse(r.is_eligible_for_root(self.path, "not-a-digest", self.rule, root))
        self.assertFalse(r.is_eligible_for_root(self.path, self.sha, "ClamAV · Heuristics.Test", root))
        self.assertFalse(r.is_eligible_for_root(self.path, self.sha, "ClamAV · PUA.Test", root))
        with patch.object(scanner, "response_root", return_value=None):
            self.assertFalse(r.eligible(self.path, self.sha, self.rule))

    def test_confirms_exact_match_rejects_partial_wrong_rule_or_missing_stamp(self):
        tag = (1, 2, 3, 4, 5, 0o100600)
        good = scanner.FileInspection.from_raw([("match", self.rule)], self.sha, tag)
        self.assertTrue(r.confirms_exact_match(good, self.sha, self.rule))
        self.assertFalse(r.confirms_exact_match(
            scanner.FileInspection.from_raw([("match", self.rule)], self.sha, None), self.sha, self.rule
        ))
        self.assertFalse(r.confirms_exact_match(
            scanner.FileInspection.from_raw([("match", self.rule)], "0" * 64, tag), self.sha, self.rule
        ))
        self.assertFalse(r.confirms_exact_match(
            scanner.FileInspection.from_raw([("match", "ClamAV · Other")], self.sha, tag), self.sha, self.rule
        ))
        self.assertFalse(r.confirms_exact_match(
            scanner.FileInspection.from_raw([("match", self.rule), ("limit", "partial")], self.sha, tag),
            self.sha, self.rule,
        ))

    def test_replacement_inode_with_identical_bytes_is_rejected(self):
        replacement = self.path.with_name("replacement.tmp")
        replacement.write_bytes(b"inert")
        replacement.chmod(0o600)
        os.replace(replacement, self.path)
        with self.assertRaisesRegex(ValueError, "Replaced download"):
            r.handle(self.log, self.engine, self.ident)
        self.assertTrue(self.path.exists())
        self.assertEqual(list(vault.items()), [])

    def test_opt_out_or_approval_between_scan_and_claim_blocks_action(self):
        for mode in ("opt_out", "approval"):
            with self.subTest(mode=mode):
                path = self.path.with_name(f"mid-{mode}")
                path.write_bytes(b"inert")
                path.chmod(0o600)
                self.log.emit("match", path, self.rule, self.sha)
                ident = r.request(self.log, path, self.sha, self.rule, self.config,
                                  scan_tag=scanner.stamp(path.stat()))
                self.assertGreater(ident, 0)
                orig_inspect = scanner.inspect_file

                def mutate_after_scan(target, eng):
                    res = orig_inspect(target, eng)
                    if mode == "opt_out":
                        p.save({"auto_quarantine": False}, self.log)
                    else:
                        row = next(row for row in self.log.recent(with_ids=True) if row[5] == ident)
                        self.log.decide(row[5], row[6]["review_token"], True)
                    return res

                expected_msg = "State changed while verifying" if mode == "opt_out" else "No current, unapproved signature match"
                with patch.object(scanner, "inspect_file", side_effect=mutate_after_scan), \
                        self.assertRaisesRegex(ValueError, expected_msg):
                    r.handle(self.log, self.engine, ident)
                self.assertTrue(path.exists())
                if mode == "opt_out":
                    p.save({"auto_quarantine": True}, self.log)

    def test_authority_expiry_after_proof_prep_prevents_pause_and_second_claim(self):
        path, ident = self.queue_native(True)
        orig_confirm = r.confirm
        calls = 0

        def expire_after_prep(*args):
            nonlocal calls
            orig_confirm(*args)
            calls += 1
            if calls == 2:
                self.engine.info["db_time"] = 0

        with patch.object(r, "confirm", side_effect=expire_after_prep), \
                self.fake_images() as (signals, _, _), \
                self.assertRaisesRegex(ValueError, "Stale definitions"):
            r.handle(self.log, self.engine, ident)
        self.assertEqual(signals, [])
        self.assertTrue(path.exists())
        self.assertEqual(list(vault.items()), [])
        self.assertEqual(self.log.db.execute("SELECT count(*) FROM vault_proofs").fetchone()[0], 0)
        # Request was already consumed before vault preparation; retrying cannot cause a second pause.
        self.engine.info["db_time"] = time.time()
        with self.fake_images() as (signals2, _, _), \
                self.assertRaisesRegex(ValueError, "Response already consumed"):
            r.handle(self.log, self.engine, ident)
        self.assertEqual(signals2, [])
        self.assertTrue(self.log.integrity()["valid"])

    def test_handle_preserves_restorable_proof_when_final_audit_commit_fails(self):
        add = r.ledger.add

        def fail_final(db, action, *args, **kwargs):
            add(db, action, *args, **kwargs)
            if action == "quarantined":
                raise sqlite3.OperationalError("simulated final commit error")

        with patch.object(r.ledger, "add", side_effect=fail_final), \
                self.assertRaisesRegex(RuntimeError, "moved to quarantine"):
            r.handle(self.log, self.engine, self.ident)
        self.assertFalse(self.path.exists())
        key, info = next(vault.items())
        self.assertEqual(info["sha"], self.sha)
        self.assertTrue(self.log.integrity()["valid"])
        vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertTrue(self.log.integrity()["valid"])


class DesktopResponse(ResponseFixture):
    """A live guided monitor may submit only its own fresh scan for confirmation."""
    def setUp(self):
        super().setUp()
        root = scanner.HOME / ".local/share/hearthav-desktop"
        root.mkdir(parents=True, mode=0o700)
        self.marker = root / ".desktop-install"
        self.marker.touch()
        self.status = dict(active=True, phase="Monitoring", pid=os.getpid(), db_time=time.time(),
                           database=42, engine="test", audit={"valid": True})
        self.engine.info["database"] = 42
        self.engine.db = ("test", 1234)
        for change in (
            patch.object(r, "DESKTOP", True),
            patch.object(scanner, "HERE", root),
            patch.object(scanner, "database_stamp", return_value=self.engine.db),
            patch.object(events, "monitor_status", return_value=self.status),
            patch.object(os, "getppid", return_value=os.getpid()),
            patch.object(guard, "health", side_effect=AssertionError("No managed service")),
        ):
            change.start()
            self.addCleanup(change.stop)

    def submit(self):
        return r.request(self.log, self.path, self.sha, self.rule, self.config,
                         scan_tag=scanner.stamp(self.path.stat()), scan_db=self.engine.db)

    def test_confirmation_requires_independent_matching_scan(self):
        ident = self.submit()
        self.assertEqual(r.pending(self.log, 1), [ident])
        with patch.object(self.engine, "scan", return_value=("clean", "")):
            with self.assertRaisesRegex(ValueError, "did not confirm"):
                r.handle(self.log, self.engine, ident)
        self.assertTrue(self.path.exists())
        r.handle(self.log, self.engine, ident)
        self.assertFalse(self.path.exists())
        self.assertEqual(len(list(vault.items())), 1)
        self.assertTrue(self.log.integrity()["valid"])
        self.assertEqual(r.pending(self.log, 1), [])
        self.assertIn("Moved to quarantine", self.log.recent()[0][3])

    def test_incomplete_or_replaced_scan_evidence_fails_closed(self):
        with self.assertRaises(ValueError):
            r.request(self.log, self.path, self.sha, self.rule, self.config)
        ident = self.submit()
        with patch.object(scanner, "database_stamp", return_value=("new", 1240)), self.assertRaises(ValueError):
            r.handle(self.log, self.engine, ident)
        self.marker.write_bytes(b"updated")
        with self.assertRaises(ValueError):
            r.handle(self.log, self.engine, ident)
        self.assertTrue(self.path.exists())

    def test_no_action_during_the_installer_transaction(self):
        ident = self.submit()
        with self.marker.open("rb") as marker:
            r.fcntl.flock(marker, r.fcntl.LOCK_EX)
            self.assertTrue(r.setup_pending())
            with self.assertRaises(ValueError):
                r.handle(self.log, self.engine, ident)
        self.assertFalse(r.setup_pending())
        self.assertTrue(self.path.exists())
        self.assertEqual(r.pending(self.log, 1), [ident])

    def test_unhealthy_or_different_monitor_cannot_authorize(self):
        ident = self.submit()
        for edit in (dict(active=False), dict(config_error=True), dict(xdg_changed=True),
                     dict(phase="Starting"), dict(audit={"valid": False}), dict(db_time=0),
                     dict(on_demand=True), dict(database=100), dict(pid=os.getpid() + 5)):
            with self.subTest(edit=edit), patch.dict(self.status, edit), self.assertRaises(ValueError):
                r.handle(self.log, self.engine, ident)
        with patch.object(guard, "managed_generation", return_value="other"), self.assertRaises(ValueError):
            r.handle(self.log, self.engine, ident)
        self.assertTrue(self.path.exists())

    def test_disabled_after_first_scan_cancels_action(self):
        ident = self.submit()
        p.save({"auto_quarantine": False}, self.log)
        with self.assertRaises(ValueError):
            r.handle(self.log, self.engine, ident)
        self.assertTrue(self.path.exists())

    def test_only_one_bounded_worker_for_fresh_requests(self):
        worker = r.DesktopVerifier()
        with patch.object(r.subprocess, "Popen") as start, patch.object(r, "headroom", return_value=0) as memory:
            worker.tick(0, self.log)
            worker.tick(1, self.log)
            start.assert_not_called()
            memory.return_value = r.START_BYTES
            worker.tick(2, self.log)
            self.assertEqual(start.call_args.args[0], ["/usr/bin/python3", "-IBS", str(scanner.HERE / "response.py")])
            child = start.return_value
            child.poll.return_value = None
            worker.tick(3, self.log)
            start.assert_called_once()
            worker.deadline = 0
            worker.tick(3, self.log)
            child.terminate.assert_called_once()
            child.poll.return_value = 0
            worker.tick(3, self.log)
            self.assertEqual(start.call_count, 2)
            worker.close()
            worker.tick(3, self.log)
            self.assertIsNone(worker.child)
            self.assertTrue(self.log.integrity()["valid"])


if __name__ == "__main__":
    unittest.main()
