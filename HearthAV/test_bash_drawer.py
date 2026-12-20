# SPDX-License-Identifier: GPL-2.0-only
"""Drawer timing with a synthetic frame clock, no display or clipboard."""
import unittest
from unittest.mock import Mock, patch

import gi.repository
import bash_drawer as drawer


class DrawerMotion(unittest.TestCase):
    def setUp(self):
        self.panel = drawer.Drawer.__new__(drawer.Drawer)
        self.panel.animation = None
        self.panel.position = 0
        self.panel.right, self.panel.top = 1024, 42
        self.panel.frame = Mock()
        self.panel.frame.get_preferred_width.return_value.natural_width = 418
        self.panel.window = self.window = Mock()
        self.window.get_settings.return_value.get_property.return_value = True
        self.window.add_tick_callback.side_effect = [1, 2, 3]
        self.panel.revealer = Mock()

    def tick(self, ms):
        callback, = self.window.add_tick_callback.call_args.args
        clock = Mock()
        clock.get_frame_time.return_value = ms * 1000
        return callback(self.window, clock)

    @patch.object(drawer.GLib, "get_monotonic_time", return_value=0)
    def test_reversal_does_not_jump_or_leave_old_ticks(self, _):
        self.panel.slide(True)
        self.assertTrue(self.tick(drawer.OPEN_MS // 2))
        halfway = self.window.move.call_args
        self.panel.slide(False)
        self.window.remove_tick_callback.assert_called_once_with(1)
        self.assertEqual(self.window.move.call_args, halfway)
        self.assertTrue(self.tick(drawer.CLOSE_MS // 2))
        closing = self.window.move.call_args
        self.assertGreater(closing.args[0], halfway.args[0])
        self.panel.slide(True)
        self.window.remove_tick_callback.assert_called_with(2)
        self.assertEqual(self.window.move.call_args, closing)
        self.assertFalse(self.tick(drawer.OPEN_MS))
        self.assertIsNone(self.panel.animation)
        self.window.move.assert_called_with(590, 42)
        self.window.hide.assert_not_called()

    def test_reduced_motion_does_not_wait_for_a_frame(self):
        with patch.object(drawer.alloy, "motion_enabled", return_value=False):
            self.panel.slide(True)
            self.window.move.assert_called_once_with(590, 42)
            self.panel.slide(False)
            self.window.hide.assert_called_once()
            self.window.add_tick_callback.assert_not_called()
            for opening in (True, False):
                self.panel.reveal(opening)
                self.panel.revealer.set_transition_duration.assert_called_with(0)
                self.panel.revealer.set_reveal_child.assert_called_with(opening)

    def test_preference_changed_during_slide(self):
        self.panel.slide(True)
        with patch.object(drawer.alloy, "motion_enabled", return_value=False):
            self.assertFalse(self.tick(0))
        self.window.move.assert_called_with(590, 42)
        self.assertIsNone(self.panel.animation)

    def test_optional_layer_needs_keyboard_support_before_taking_window(self):
        layer = Mock()
        layer.is_supported.return_value = True
        with patch.object(drawer.gi, "require_version"), \
                patch.dict(gi.repository.__dict__, GtkLayerShell=layer):
            layer.set_keyboard_mode = None
            drawer.anchor(self.window)
            layer.init_for_window.assert_not_called()
            layer.set_keyboard_mode = Mock()
            drawer.anchor(self.window)
            layer.init_for_window.assert_called_once_with(self.window)
            layer.set_keyboard_mode.assert_called_once_with(self.window, layer.KeyboardMode.NONE)

    def test_loading_and_review_offer_both_choices_and_describe_escape(self):
        panel = self.panel
        for name in ("overlay", "on_close", "set_status", "note", "copy", "discard", "report",
                     "view", "fit_report", "reveal", "warning"):
            setattr(panel, name, Mock())
        panel.loading()
        panel.discard.show.assert_called_once_with()
        self.assertIn("Escape requests the original", panel.set_status.call_args.args[1])
        panel.key(None, Mock(keyval=drawer.Gdk.KEY_Escape))
        panel.on_close.assert_called_once_with(True)
        panel.cleared(False)
        self.assertIn("Don’t paste", panel.warning.call_args.args[0])
        panel.note.get_text.return_value = panel.warning.call_args.args[0]
        panel.result("unknown", [])
        self.assertIn("Don’t paste", panel.note.set_text.call_args.args[0])
        self.assertIn("Escape dismisses", panel.note.set_text.call_args.args[0])
        panel.close_window()
        panel.on_close.assert_called_with(False)
        panel.copy_failed()
        self.assertEqual(panel.set_status.call_args.args[0], "Copy unconfirmed")
        self.assertIn("Try again", panel.set_status.call_args.args[1])
        panel.close_window()
        panel.on_close.assert_called_with(False)

    def test_manual_notice_has_no_copy_button_and_resets_for_next_review(self):
        panel = self.panel
        for name in ("overlay", "on_close", "set_status", "note", "copy", "discard", "present_review"):
            setattr(panel, name, Mock())
        panel.unavailable()
        panel.copy.hide.assert_called_once_with()
        panel.discard.set_label.assert_called_once_with("Close")
        self.assertIn("Private", panel.set_status.call_args.args[1])
        panel.close_window()
        panel.on_close.assert_called_once_with(False)
        panel.loading()
        panel.copy.show.assert_called_once_with()
        panel.discard.set_label.assert_called_with("Close and Discard")
