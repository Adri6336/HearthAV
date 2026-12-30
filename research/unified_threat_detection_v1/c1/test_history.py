"""Reject a changed source claim, a substituted original run and incomplete post-fix measurements."""

import json
from pathlib import Path
import shutil
import tempfile
import unittest

import history
import postfix
from sources import HERE
from wire import canonical


class SourceTests(unittest.TestCase):
    def test_replay_keeps_the_original_measurements_separate(self):
        summary = postfix.verify(HERE / "postfix")
        self.assertEqual(summary["measured"], 7200)
        self.assertEqual(summary["at_or_above_limit"], 0)
        self.assertEqual(summary["outputs"]["static"]["rows"], 885)
        with self.assertRaises(ValueError):
            postfix.verify(HERE / "evidence")
        with self.assertRaises(ValueError):
            history.fixed("--help")

    def test_incomplete_post_fix_measurement_fails(self):
        for name, change in (
            ("manifest", lambda d: d["production"].update(history.original()["production"])),
            ("guest-direct-2", lambda d: d["digests"].update(static="0" * 64)),
            ("boot-2", lambda d: d.update(image_id="unknown")),
            ("summary", lambda d: d.update(measured=7199)),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "copy"
                shutil.copytree(HERE / "postfix", root)
                file = root / (name + ".json")
                obj = json.loads(file.read_bytes())
                change(obj)
                file.write_bytes(canonical(obj))
                with self.assertRaises(ValueError):
                    postfix.verify(root)
