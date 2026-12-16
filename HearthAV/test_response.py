#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Automatic actions tested against disposable user files. No real process signals."""
from pathlib import Path
import os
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
            (r, "DOWNLOADS", self.path.parent),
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

    def test_quarantine_and_restore(self):
        r.handle(self.log, self.engine, self.ident)
        self.assertFalse(self.path.exists())
        key, info = next(vault.items())
        self.assertEqual(info["sha"], self.sha)
        vault.restore(key)
        self.assertEqual(self.path.read_bytes(), b"inert")
        self.assertTrue(self.log.integrity()["valid"])
        self.assertFalse(r.request(self.log, self.path, self.sha, self.rule, self.config))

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
        with patch.object(r, "pause_one") as pause:
            r.handle(self.log, self.engine, self.ident)
            pause.assert_not_called()
        self.assertTrue(self.path.exists())


if __name__ == "__main__":
    unittest.main()
