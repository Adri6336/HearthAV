"""Replay public Unified controls independently of the read-only evidence regrade."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "scripts")]

from grading import encode
import paired_baselines as history
import verify_c1 as c1

PARSER_PATHS = {"HearthAV/src/hearthshell/hearthshell_parser.py",
                "HearthAV/src/hearthshell/hearthshell_words.py"}


class CompatibilityTests(unittest.TestCase):
    def test_frozen_suite_with_its_original_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            study = c1.stage_scanner_repeat(root)
            result = subprocess.run([sys.executable, "-IBS", "-m", "unittest", "discover", "-s", ".",
                                     "-p", "test_*.py"], cwd=study, env=c1.archive_env(root),
                                    timeout=150, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertRegex(result.stderr, r"Ran [1-9]\d* tests")
            self.assertEqual(result.stderr.strip().splitlines()[-1], "OK")

    def test_public_worker_with_pre_change_and_new_parser(self):
        """Run the direct host worker. Compare its three deterministic streams, excluding timing."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            study = c1.stage_scanner_repeat(root / "archive")
            pin = c1.read(study / "postfix/manifest.json")
            subprocess.check_output([sys.executable, "-IBS", study / "review/challenge.py",
                                     "export", "--output", root / "input"], cwd=root, timeout=60)
            payload = (root / "input/challenge.jsonl").read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), pin["public_sha256"])
            self.assertEqual(payload.count(b"\n"), 10371)
            expected = pin["adapters"] | pin["production"] | pin["harness"]
            products = {title: after for title, _, after in history.PRODUCT_PAIRS}
            for rev, changes in ((history.ANCHOR, set()), (history.PARSER_CANDIDATE, PARSER_PATHS),
                                 (products["Integration"], PARSER_PATHS), (products["Optional build"], PARSER_PATHS)):
                with self.subTest(revision=rev):
                    run = root / rev
                    worker = c1.C1.relative_to(c1.ROOT) / "worker.py"
                    # Stage only the locked pack. Neither answers nor reviewer code enter it.
                    pack = {}
                    for name in pin["pack_roots"]:
                        self.assertIn(name, expected)
                        path = run / name
                        self.assertTrue(path.resolve().is_relative_to(run))
                        path.parent.mkdir(parents=True, exist_ok=True)
                        data = c1.git("show", f"{rev}:{name}")
                        path.write_bytes(data)
                        pack[name] = hashlib.sha256(data).hexdigest()
                    self.assertEqual(len(pack), 20)
                    self.assertEqual({k for k in pack if pack[k] != expected[k]}, changes)
                    result = json.loads(subprocess.check_output(
                        [sys.executable, "-IBS", worker, "direct"], cwd=run, input=payload,
                        timeout=pin["worker_limit_s"]))
                    self.assertEqual(result["meta"]["pack"], pack)
                    self.assertEqual(result["meta"]["public_sha256"], pin["public_sha256"])
                    self.assertEqual(result["meta"]["mode"], "direct")
                    streams = {"replies.jsonl": result["replies"].encode("ascii"),
                               "static.jsonl": result["static"].encode("ascii"),
                               "corpus.json": encode(result["corpus"]) + b"\n"}
                    for name, actual in streams.items():
                        self.assertEqual(actual, (study / "evidence" / name).read_bytes(), name)


if __name__ == "__main__":
    unittest.main()
