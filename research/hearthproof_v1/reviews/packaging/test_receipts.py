"""Check that partial, failed and inconsistent package trials cannot grade as complete."""

import gzip
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_matrix
import site_guest
import startup


class ReceiptTests(unittest.TestCase):
    def test_execution_alone_cannot_satisfy_the_site_checks(self):
        with gzip.open(HERE.parent / "gates/guests/execution.log.gz") as source:
            raw = source.read()
        # Even a successful execution-only run labelled with the right interpreter must fail.
        with self.assertRaisesRegex(ValueError, "site boundary"):
            site_guest.check_log(b"Python 3.10.12\n" + raw)

    def test_incomplete_guest_results(self):
        with gzip.open(HERE / "guest/site.log.gz") as source:
            raw = source.read()
        site_guest.check_log(raw)
        for old, new in ((b"Python 3.10.12", b"Python 3.12.3"),
                         (b"SYSTEM_PYTHON_SITE_BOUNDARY 1001", b""),
                         (b'"python_denied": 22', b'"python_denied": 21'),
                         (b'"python_reads": 20', b'"python_reads": 0'),
                         (b"SYSTEM_RECOVERY_PASS", b""), (b"MANAGED-VM-EXIT 0", b"MANAGED-VM-EXIT 1")):
            self.assertIn(old, raw)
            with self.subTest(marker=old), self.assertRaises(ValueError):
                site_guest.check_log(raw.replace(old, new, 1))

    def test_inconsistent_builds(self):
        for edit in (dict(files=259), dict(caches=66), dict(size=build_matrix.LIMIT + 1),
                     dict(verified=False), dict(repeat_sha256="0" * 64)):
            report = json.loads((HERE / "builds.json").read_bytes())
            report["builds"]["site"][1].update(edit)
            with self.subTest(changed=list(edit)), self.assertRaises(ValueError):
                build_matrix.validate(report)

    def test_startup_checks_every_row(self):
        for edit in (dict(side="before"), dict(startup_ns=6_000_000_001), dict(preload_count=36),
                     dict(replies_sha256="0" * 64), dict(caches=66)):
            report = json.loads((HERE / "startup.json").read_bytes())
            report["runs"][1].update(edit)
            with self.subTest(changed=list(edit)), self.assertRaises(ValueError):
                startup.verify(report)
        report = json.loads((HERE / "startup.json").read_bytes())
        report["runs"][-1]["confinement"]["seccomp_active"] = False
        with self.assertRaisesRegex(ValueError, "worker flags"):
            startup.verify(report)


if __name__ == "__main__":
    unittest.main()
