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
        self.ident = r.request(self.log, self.path, self.sha, self.rule, self.config)
        self.assertGreater(self.ident, 0)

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


if __name__ == "__main__":
    unittest.main()
