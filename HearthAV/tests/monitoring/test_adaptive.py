#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
import copy
import json
import math
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import adaptive as a
import preferences as p
import scanner
import audit


class Profiles(unittest.TestCase):
    def test_model(self):
        model = a.Model()
        normal = [0.0, 0.0, 0.0, 0.4, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
        unusual = [1.0, 1.0, 1.0, 0.9, 0.95, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 1.0]
        first = model.observe(normal, True, "balanced")[1]
        for _ in range(800):
            novel, loss, *_ = model.observe(normal, True, "balanced")
            self.assertFalse(novel)
        self.assertLess(loss, first / 10)
        self.assertFalse(model.observe(unusual, False, "balanced")[0])
        model.age = 1801.0
        self.assertFalse(model.observe(normal, False, "balanced")[0])
        before = copy.deepcopy(vars(model))
        self.assertTrue(model.observe(unusual, True, "balanced")[0])
        self.assertEqual(before["encoder"], model.encoder)
        self.assertEqual(before["samples"], model.samples)
        self.assertEqual(vars(a.Model(json.loads(json.dumps(vars(model))))), vars(model))

    def test_poison_limit(self):
        b = a.Baseline()
        for i in range(300):
            b.score("process", i, [0.0] * 12, True, "balanced")
        self.assertEqual(b.models["process"].samples, 64)
        self.assertEqual(b.models["file"].samples, 0)

    def test_baseline_rejects(self):
        for bad in [[], {"file": None, "process": None}, {"file": {}, "process": []}, 1]:
            with self.assertRaises(ValueError):
                a.Baseline(bad)
        for bad in [math.inf, math.nan, 1000000, "NaN", False]:
            m = a.Model()
            m.decoder[0][0] = bad
            with self.assertRaises(ValueError):
                a.Model(vars(m))
        # Tampered statistics above strict clamping bounds must be rejected
        for field, value in (("mean", 1.0), ("mean", 0.26), ("variance", 1.0), ("variance", 0.16)):
            m = a.Model()
            setattr(m, field, value)
            with self.assertRaises(ValueError):
                a.Model(vars(m))

    def test_baseline_hmac_integrity(self):
        import events
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir(mode=0o700)
            with patch.object(events, "STATE", state_dir):
                b = a.Baseline()
                b.score("file", "k1", [0.0] * 12, True, "balanced")
                b.checkpoint(True)
                self.assertFalse((state_dir / a.MODEL_MAC).exists())
                saved = json.loads((state_dir / a.MODEL).read_text())
                self.assertEqual(a.Baseline.from_disk(saved).summary(), b.summary())
                models = saved["state"]["models"]
                for invalid in (saved["state"], models, {**saved, "mac": None},
                                {**saved, "version": 2}, {**saved, "version": 4}):
                    with self.assertRaises(ValueError):
                        a.Baseline.from_disk(invalid)
                # An interrupted write leaves the last authenticated state intact.
                b.dirty = True
                with patch.object(events, "save", side_effect=OSError("disk full")), self.assertRaises(OSError):
                    b.checkpoint(True)
                self.assertTrue(b.dirty)
                self.assertEqual(json.loads((state_dir / a.MODEL).read_text()), saved)
                # Migrate a verified legacy sidecar, and reject a changed body.
                tag = state_dir / a.MODEL_MAC
                tag.write_text(a.sign_state(models, (state_dir / a.KEY_FILE).read_bytes()))
                tag.chmod(0o600)
                old = a.Baseline.from_disk(models)
                self.assertTrue(old.dirty)
                self.assertEqual(old.summary(), b.summary())
                models["file"]["mean"] = 0.24
                for invalid in (saved, models):
                    with self.assertRaises(ValueError):
                        a.Baseline.from_disk(invalid)
                (state_dir / a.KEY_FILE).unlink()
                with self.assertRaises(ValueError):
                    a.Baseline.from_disk(saved)
                tag.unlink()
                self.assertEqual(a.Baseline.from_disk(models).models["file"].samples, 0)

    def test_preferences(self):
        self.assertFalse(p.DEFAULTS["pause_process"] or p.DEFAULTS["auto_quarantine"])
        for data in [
            {"auto_quarantine": 1},
            {"pause_process": "yes"},
            {"batch_size": True},
            {"path": "test"},
            {"energy": "off"},
            {"pause_process": True, "watch_processes": False},
        ]:
            with self.assertRaises(ValueError):
                p.validate(data)

    def test_energy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertFalse(p.battery(root))
            (root / "BAT0").mkdir()
            (root / "BAT0/status").write_text("Discharging")
            self.assertTrue(p.battery(root))
        power = p.schedule(p.DEFAULTS, False)
        low = p.schedule(p.DEFAULTS, True)
        self.assertLess(low["batch"], power["batch"])
        self.assertLess(low["mappings"] / low["interval"], power["mappings"] / power["interval"])

    def test_hooks(self):
        # Inert strings only. These fixtures never enter an interpreter.
        for name, text, key in [
            ("lab.pth", b"import demo # /tmp/", "developer.python_startup"),
            (
                "package.json",
                b'{"scripts":{"postinstall":"https://example.invalid"}}',
                "developer.install_hook",
            ),
            (".mcp.json", b'{"mcpServers":{"demo":{"command":"/tmp/test"}}}', "developer.agent_command"),
            ("sample.py", b"process.env TOKEN .npmrc requests.post", "developer.token_transfer"),
        ]:
            hits = scanner.rules(Path(name), text, 0)
            self.assertIn(key, [audit.classify("review", r)[1] for r in hits])
        for name, text in [
            ("site.pth", b"import local_helper"),
            ("package.json", b'{"name":"lib"}'),
            ("mcp.json", b'{"mcpServers":{"demo":{"command":"localtool"}}}'),
        ]:
            self.assertFalse(scanner.rules(Path(name), text, 0))

    def test_entropy(self):
        self.assertAlmostEqual(a.entropy(bytes(range(256))), 1.0)
        self.assertEqual(a.entropy(b"x" * 1024), 0.0)


if __name__ == "__main__":
    unittest.main()
