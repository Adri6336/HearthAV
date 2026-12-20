# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the guest observer in a disposable home with real inotify watches."""
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import deception
from vm import desktop_lifecycle as guest


class GuestDecoys(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)/"guest"
        (self.home/"Documents").mkdir(parents=True)
        self.state = self.home/".local/state/hearthav-desktop"
        for context in (patch.multiple(guest, HOME=self.home, STATE=self.state),
                        patch.object(guest, "run", side_effect=AssertionError("unexpected guest command")),
                        patch.object(deception, "_attribute_open_path", return_value=(None, "", False)),
                        patch.object(deception, "_seat_recently_active", return_value=False)):
            context.start()
            self.addCleanup(context.stop)
        self.emit = Mock()
        self.manager = deception.DeceptionManager(self.emit, home=self.home, state_dir=self.state, active_sockets=False)
        self.addCleanup(self.manager.close)
        self.report = {"deception": self.manager.summary()}

    def test_live_check_is_quiet_and_positive_control_still_signals(self):
        for _ in range(5):
            guest.check_live_decoys(self.report)
        self.manager._poll_inotify(time.monotonic())
        self.emit.assert_not_called()
        # Deliberate read on this isolated fixture proves the watch is effective.
        (self.state/deception.STATE_FILE).read_bytes()
        self.manager._poll_inotify(time.monotonic())
        self.assertIn("deception.meta_recon", [call.kwargs["rule_id"] for call in self.emit.call_args_list])

    def test_live_check_requires_complete_three_file_coverage(self):
        for change in ({"active": False}, {"configured_decoys": 2}, {"managed_decoys": 2},
                       {"configured_decoys": 3.0}, {"coverage_incomplete": True}, {"event_overflows": 1}):
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "coverage"):
                guest.check_live_decoys({"deception": self.report["deception"] | change})
        with self.assertRaisesRegex(RuntimeError, "coverage"):
            guest.check_live_decoys({})

    def test_live_check_rejects_missing_duplicate_and_linked_files(self):
        document, = (self.home/"Documents").glob("*.pdf")
        extra = document.with_name("extra.pdf")
        extra.write_bytes(b"inert")
        with self.assertRaisesRegex(RuntimeError, "Expected one"):
            guest.check_live_decoys(self.report)
        extra.unlink()
        saved = self.home/"fixture"
        document.rename(saved)
        with self.assertRaisesRegex(RuntimeError, "Expected one"):
            guest.check_live_decoys(self.report)
        document.symlink_to(saved)
        with self.assertRaisesRegex(RuntimeError, "Invalid"):
            guest.check_live_decoys(self.report)
        document.unlink()
        os.link(saved, document)
        with self.assertRaisesRegex(RuntimeError, "Invalid"):
            guest.check_live_decoys(self.report)

    def test_removal_checks_inventory_and_unregistered_residuals(self):
        self.manager.close()
        with self.assertRaisesRegex(RuntimeError, "Untouched"):
            guest.check_removed_decoys()
        self.assertEqual(deception.cleanup(self.state), 3)
        guest.check_removed_decoys()
        (self.home/"Documents"/"unregistered.pdf").write_bytes(b"inert")
        with self.assertRaisesRegex(RuntimeError, "Residual"):
            guest.check_removed_decoys()


if __name__ == "__main__":
    unittest.main()
