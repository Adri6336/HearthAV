#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Automatic actions tested against disposable user files. No real process signals."""
from pathlib import Path
import os
import sqlite3
import tempfile
import sys
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import response as r
import preferences as p
import vault
import scanner
import events
import guard
import monitor
import notify


class Responses(unittest.TestCase):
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
        self.ident = r.request(self.log, self.path, self.sha, self.rule, self.config,
                               scan_tag=scanner.stamp(self.path.stat()))
        self.assertGreater(self.ident, 0)

    def live_check(self):
        worker = monitor.Scans(None, self.log.emit)
        worker.settings = self.config
        worker.responder = self.log
        worker.check(self.path, self.engine)
        return worker.request_id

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
            if action == "quarantined":
                raise sqlite3.OperationalError("simulated failure")
        with patch.object(r.ledger, "add", side_effect=fail), self.assertRaises(sqlite3.OperationalError):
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

    def test_daily_engine_eligible_with_pause_process(self):
        now = int(time.time())
        self.config.update(pause_process=True, auto_quarantine=True)
        p.save(self.config, self.log)
        with self.log.db:
            self.log.db.execute("UPDATE responses SET policy=?", (r.ledger.digest(self.config),))
        class FakeDaily:
            info = {"db_time": now, "database": 42}
            db = ("stable",)
            proc = SimpleNamespace(poll=lambda: None)
            sock = SimpleNamespace(fileno=lambda: 5)
            supports = lambda self_, sha, reason: True
            current = lambda self_: None
            scan = lambda self_, fd: ("match", self.rule)
            __enter__ = lambda self_: self_
            __exit__ = lambda *a: None
        fake_daily = FakeDaily()
        health = dict(healthy=True, unit_checks_pending=False, checked_at=now)
        monitor_status = dict(pid=123, updated=now, engine="1.5.5", db_time=now, database=42,
                              protections=self.config, audit=dict(valid=True))
        with patch.object(notify, "MANAGED", True), \
             patch.object(notify, "load", return_value=monitor_status), \
             patch.object(guard, "health", return_value=health), \
             patch.object(guard, "verify", return_value=dict(ok=True, manifest="ok")), \
             patch.object(guard, "managed_generation", return_value=None), \
             patch.object(scanner, "database_stamp", return_value=("stable",)), \
             patch.object(scanner, "daily_candidate", return_value=True), \
             patch.object(scanner, "DailyEngine", return_value=fake_daily) as daily_cls, \
             patch.object(scanner, "Engine", side_effect=AssertionError("Should use DailyEngine")):
            with r.OnDemand() as od:
                r.handle(self.log, od, self.ident)
            daily_cls.assert_called_once()
        self.assertFalse(self.path.exists())

    def test_keep_paused_and_terminate_on_confirm(self):
        import contextlib
        import io
        import signal as sig
        for mode, expected_sig in (("keep_paused", None), ("terminate_on_confirm", sig.SIGKILL)):
            with self.subTest(mode=mode):
                sent = []
                control = io.BytesIO()
                proc = SimpleNamespace(name="99999")
                with patch.object(Path, "iterdir", return_value=[proc]), \
                     patch.object(r, "same_image", return_value=True), \
                     patch.object(r, "eligible_image", return_value=True), \
                     patch.object(os, "pidfd_open", return_value=77, create=True), \
                     patch.object(os, "close"), \
                     patch.object(r, "watchdog", return_value=contextlib.nullcontext(control)), \
                     patch.object(sig, "pidfd_send_signal", side_effect=lambda fd, s: sent.append((fd, s)), create=True):
                    with r.pause_matching(self.path, self.path.stat(), **{mode: True}) as count:
                        self.assertEqual(count, 1)
                self.assertEqual(sent[0], (77, sig.SIGSTOP))
                if expected_sig is None:
                    self.assertEqual(len(sent), 1)
                else:
                    self.assertEqual(sent[1:], [(77, expected_sig)])
                self.assertTrue(control.getvalue().endswith(r.resume.DONE))
        # On failure inside context, fail-safe still resumes via SIGCONT
        sent = []
        control = io.BytesIO()
        proc = SimpleNamespace(name="99999")
        with patch.object(Path, "iterdir", return_value=[proc]), \
             patch.object(r, "same_image", return_value=True), \
             patch.object(r, "eligible_image", return_value=True), \
             patch.object(os, "pidfd_open", return_value=77, create=True), \
             patch.object(os, "close"), \
             patch.object(r, "watchdog", return_value=contextlib.nullcontext(control)), \
             patch.object(sig, "pidfd_send_signal", side_effect=lambda fd, s: sent.append((fd, s)), create=True):
            with self.assertRaises(RuntimeError):
                with r.pause_matching(self.path, self.path.stat(), terminate_on_confirm=True):
                    raise RuntimeError("quarantine aborted")
        self.assertEqual(sent, [(77, sig.SIGSTOP), (77, sig.SIGCONT)])

    def test_drain_retains_pause_on_confirmed_native_malware(self):
        import contextlib
        import io
        import signal as sig
        elf_path = self.path.with_name("fixture.elf")
        elf_bytes = b"\x7fELF" + b"\x00" * 60
        elf_path.write_bytes(elf_bytes)
        elf_path.chmod(0o600)
        sha = scanner.hashlib.sha256(elf_bytes).hexdigest()
        self.config.update(pause_process=True, auto_quarantine=True)
        p.save(self.config, self.log)
        with self.log.db:
            self.log.db.execute("UPDATE responses SET claimed=1 WHERE event_id=?", (self.ident,))
        self.log.emit("match", elf_path, self.rule, sha)
        ident = r.request(self.log, elf_path, sha, self.rule, self.config,
                          scan_tag=scanner.stamp(elf_path.stat()))
        self.assertGreater(ident, 0)
        sent = []
        control = io.BytesIO()
        proc = SimpleNamespace(name="99998")
        with patch.object(Path, "iterdir", return_value=[proc]), \
             patch.object(r, "same_image", return_value=True), \
             patch.object(r, "eligible_image", return_value=True), \
             patch.object(os, "pidfd_open", return_value=88, create=True), \
             patch.object(os, "close"), \
             patch.object(r, "watchdog", return_value=contextlib.nullcontext(control)), \
             patch.object(sig, "pidfd_send_signal", side_effect=lambda fd, s: sent.append((fd, s)), create=True):
            rc = r.drain(self.log, self.engine, [ident])
        self.assertEqual(rc, 0)
        # Confirmed native malware is held paused (SIGSTOP only, never resumed with SIGCONT).
        self.assertEqual(sent, [(88, sig.SIGSTOP)])
        self.assertTrue(control.getvalue().endswith(r.resume.DONE))
        self.assertFalse(elf_path.exists())
        actions = [row[0] for row in self.log.db.execute(
            "SELECT action FROM activity ORDER BY seq ASC"
        ).fetchall()]
        self.assertIn("pause_retained", actions)
        self.assertNotIn("pause_resumed", actions)
        self.assertTrue(self.log.integrity()["valid"])


if __name__ == "__main__":
    unittest.main()
