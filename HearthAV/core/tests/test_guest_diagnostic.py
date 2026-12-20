#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Test the guest's optional totals reader with synthetic inputs and no procfs."""
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

CONTROLS = Path(__file__).resolve().parents[1] / "bpf/tests/controls.py"
TEST = runpy.run_path(str(CONTROLS))["TEST"]


class GuestDiagnostic(unittest.TestCase):
    def collect(self, failures, data):
        start = TEST.index("    probe_totals()")
        end = TEST.index("\n    probe_totals\n", start)
        script = TEST[start:end].replace('/proc/"$pid"/fdinfo/*', 'input').replace("/bin/busybox awk", "read_totals")
        # A failed read may even have printed partial data. An attempt must
        # succeed as a whole before it contributes any totals to the output.
        wrapper = """set -eu
read_totals() {
    n=$(cat count)
    echo "$((n + 1))" >count
    if test "$n" -lt MAX_FAILURES; then echo PARTIAL; return 1; fi
    awk "$@"
}
""".replace("MAX_FAILURES", str(failures))
        with tempfile.TemporaryDirectory() as path:
            (Path(path) / "input").write_text(data)
            (Path(path) / "count").write_text("0")
            lines = subprocess.check_output(["/bin/sh", "-c", wrapper + script + "\nprobe_totals\n"],
                                            cwd=path, text=True, timeout=5)
            return int((Path(path) / "count").read_text()), lines.splitlines()

    def test_only_one_complete_observation_is_emitted(self):
        for failures in (0, 1, 2):
            with self.subTest(failures=failures):
                n, lines = self.collect(failures, "missed: 3\nother: 4\nmissed: 5\n")
                self.assertEqual(n, failures + 1)
                self.assertEqual(lines, ["UDP_PROBE_INCOMPLETE"] * failures +
                                 ["UDP_PROBE_TOTALS fields=2 missed=8"])

    def test_unavailable_after_three_failures(self):
        n, lines = self.collect(5, "missed: 9\n")
        self.assertEqual(n, 3)
        self.assertEqual(lines, ["UDP_PROBE_INCOMPLETE"] * 3 + ["UDP_PROBE_COUNTERS_UNAVAILABLE"])

    def test_missing_kernel_fields_are_distinct(self):
        self.assertEqual(self.collect(0, "other: 12\nmissed: unknown\n"),
                         (1, ["UDP_PROBE_TOTALS fields=0 missed=0"]))


if __name__ == "__main__":
    unittest.main()
