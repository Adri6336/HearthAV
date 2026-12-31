"""Exercise the GTK comparison page against recorded evidence without modifying the archive."""

from concurrent.futures import Future
import os
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))


def labels(widget, gtk):
    if isinstance(widget, gtk.Label):
        yield widget.get_text()
    if isinstance(widget, gtk.Container):
        for child in widget.get_children():
            yield from labels(child, gtk)


@unittest.skipUnless(os.environ.get("HEARTHAV_GTK_TESTS") == "1", "requires a private GTK display")
class ComparisonPage(unittest.TestCase):
    def setUp(self):
        import study_viewer as ui
        self.assertTrue(ui.Gtk.init_check()[0])
        self.ui = ui
        self.window = ui.Gtk.OffscreenWindow()
        self.view = ui.Viewer(self.window)
        self.window.set_default_size(940, 760)
        self.window.show_all()
        self.addCleanup(self.window.hide)
        self.addCleanup(self.view.reader.shutdown, wait=True, cancel_futures=True)

    def open_page(self, key):
        view = self.view
        view.menu.set_active_id(key)
        self.assertEqual(view.stamp[0], key)
        view.tabs.set_current_page(0)
        view.tabs.set_current_page(view.tabs.page_num(view.comparisons))

    def check_page(self, key, valid):
        view = self.view
        deadline = time.monotonic() + 60
        while view.comparison_count is None:
            self.assertLess(time.monotonic(), deadline, "comparison did not finish")
            self.ui.GLib.MainContext.default().iteration(False)
            time.sleep(.01)
        while self.ui.Gtk.events_pending():
            self.ui.Gtk.main_iteration_do(False)
        self.window.check_resize()
        self.assertTrue(self.window.get_pixbuf())
        self.assertLessEqual(self.window.get_allocated_width(), 940)
        page = "\n".join(labels(view.comparison_body, self.ui.Gtk))
        self.assertEqual("Comparison evidence could not be verified" in page, not valid, page)
        if valid:
            baselines = self.ui.baselines
            snapshot = self.ui.tracker.load(self.ui.tracker.PROGRAMS[key])
            expected = (len(baselines.pairs(snapshot)) + len(baselines.PRODUCT_PAIRS) +
                        len(baselines.parser_pairs(snapshot[0]["git"]["baseline"])))
            self.assertEqual(view.comparison_count, expected)
            for marker in ("0/6 → 6/6", "blocks 3, 6", "block 5", "Optional build", "71fc4e45 → 98822095"):
                self.assertIn(marker, page)
        else:
            self.assertEqual(view.comparison_count, 0)
            self.assertNotIn("Optional build", page)
            self.assertNotIn("0/6 → 6/6", page)
        width = view.comparisons.get_hadjustment()
        self.assertGreater(width.get_page_size(), 0)
        self.assertLessEqual(width.get_upper(), width.get_page_size())
        view.tabs.set_current_page(1)
        self.assertEqual(view.tabs.get_current_page(), 1)
        self.assertTrue(view.listing.get_children())

    def test_switch_late_failure_recording_faults_and_recovery(self):
        # Model a previous programme's slow read completing after the user has switched.
        late = Future()
        late.set_running_or_notify_cancel()
        with patch.object(self.view.reader, "submit", return_value=late):
            self.open_page("hearthproof")
        self.assertIs(self.view.pending, late)
        self.open_page("unified")
        late.set_exception(ValueError("previous programme"))
        self.check_page("unified", True)

        history = self.ui.baselines
        pair, = [(a, b) for name, a, b in history.PRODUCT_PAIRS if name == "Optional build"]
        folder = history.compare.ARCHIVE / history.compare.name(*pair)
        original = history.schema._read_regular_bytes
        for key, filename in (("hearthproof", history.compare.RAW), ("unified", history.compare.REPORT)):
            def faulty(path, limit):
                if path != folder / filename:
                    return original(path, limit)
                if filename == history.compare.RAW:
                    raise FileNotFoundError(filename)
                return original(path, limit) + b" "

            with self.subTest(file=filename), patch.object(history.schema, "_read_regular_bytes", side_effect=faulty):
                self.open_page(key)
                self.check_page(key, False)
        self.open_page("hearthproof")
        self.check_page("hearthproof", True)


if __name__ == "__main__":
    unittest.main()
