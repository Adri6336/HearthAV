"""Offline tests of atomic notebook publication and reader consistency."""

import copy
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_tracker as tracker


class TrackerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        shutil.copytree(tracker.HP / "state", self.home / "state")
        self.data = tracker.load(self.home)

    def test_checked_in_notebooks(self):
        for home in tracker.PROGRAMS.values():
            tracker.load(home, check_notebook=True)

    def test_cannot_remove_an_earlier_observation(self):
        self.data[3].pop(0)
        with self.assertRaisesRegex(ValueError, "history"):
            tracker.publish(self.home, self.data)

    def test_no_silent_replacement_by_stale_writer(self):
        other = copy.deepcopy(self.data)
        self.data[0]["scope"] = "Fresh review."
        tracker.publish(self.home, self.data)
        with self.assertRaisesRegex(ValueError, "stale"):
            tracker.publish(self.home, other)
        self.assertIn("Fresh review.", (self.home / "LAB_NOTEBOOK.md").read_text())

    def test_torn_update_is_not_published(self):
        (self.home / "state/benchmarks.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "snapshot"):
            tracker.load(self.home)
        with self.assertRaisesRegex(ValueError, "changed state"):
            tracker.publish(self.home, self.data)

    def test_doubled_boot_count_is_not_an_extra_trial(self):
        self.data[0]["vm_lab"]["retained_boots"] *= 2
        with self.assertRaisesRegex(ValueError, "boot count"):
            tracker.publish(self.home, self.data)


if __name__ == "__main__":
    unittest.main()
