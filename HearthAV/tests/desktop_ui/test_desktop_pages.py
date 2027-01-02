# SPDX-License-Identifier: GPL-2.0-only
"""Offline unit tests for desktop_authority, desktop_network, desktop_review, and desktop_settings."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
import desktop_authority
import desktop_network
import desktop_review
import desktop_settings
import events
import preferences


class _FakeWidget:
    """Minimal headless widget double supporting text, sensitivity, visibility, and active state."""

    def __init__(self, *, active=False, text="", sensitive=True, visible=True):
        self.active = active
        self.text = text
        self.sensitive = sensitive
        self.visible = visible
        self.tooltip = None
        self.label = ""
        self._acc = Mock()

    def set_text(self, value):
        self.text = value

    def get_text(self):
        return self.text

    def set_label(self, value):
        self.label = value

    def set_sensitive(self, value):
        self.sensitive = bool(value)

    def get_sensitive(self):
        return self.sensitive

    def set_visible(self, value):
        self.visible = bool(value)

    def get_visible(self):
        return self.visible

    def set_active(self, value):
        self.active = value

    def get_active(self):
        return self.active

    def set_active_id(self, value):
        self.active = value

    def get_active_id(self):
        return self.active

    def set_tooltip_text(self, value):
        self.tooltip = value

    def set_expanded(self, value):
        self.expanded = bool(value)

    def get_accessible(self):
        return self._acc

    def get_vadjustment(self):
        return Mock()

    def show(self):
        self.visible = True

    def hide(self):
        self.visible = False

    def set_valign(self, _):
        pass

    def get_buffer(self):
        return self

    def get_bounds(self):
        return (0, len(self.text))

    def get_text(self, *args):
        return self.text


class _NetHost(desktop_network.NetworkPageMixin):
    def __init__(self, tool: Path):
        self.network_tool = tool
        self.closed = False
        self.network_busy = False
        self.network_ready = False
        self.apps_ready = False
        self.network_feedback = False
        self.network_profile = None
        self.network_mode = None
        self.policy_revision = None
        self.policy_checked = None
        self.network_choices = {
            "balanced": ("Balanced", "b"),
            "shadow": ("Preview", "p"),
            "strict": ("Strict", "s"),
        }
        self.nav = {"Network": _FakeWidget()}
        for name in (
            "zone_warning", "zone_instructions", "network_activity", "network_help",
            "network_title", "network_detail", "network_choice", "network_heading",
            "profile_row", "network_try", "network_explain", "manage_apps",
            "network_controls", "network_advanced", "policy_load_button",
            "vpn_button", "policy_try", "network_end", "network_note",
            "evidence", "policy_text", "policy_result",
        ):
            setattr(self, name, _FakeWidget())
        self.refresh = Mock()


class _ReviewHost(desktop_review.ReviewAndActivityMixin):
    def __init__(self):
        self.closed = False
        self.exporting = False
        self.log = Mock()
        self.result = _FakeWidget()
        self.needs_attention = _FakeWidget()
        self.alert_count = _FakeWidget()
        self.nav = {"Activity": _FakeWidget()}
        self.activity_scope = _FakeWidget()
        self.isolate = _FakeWidget()
        self.allow = _FakeWidget()
        self.dismiss_btn = _FakeWidget()
        self.inspect = _FakeWidget()
        self.deep_probe_btn = _FakeWidget()
        self.activity_export = _FakeWidget()
        self.more = _FakeWidget()
        self.finding_header = _FakeWidget()
        self.finding_path = _FakeWidget()
        self.question = _FakeWidget()
        self.explanation = _FakeWidget()
        self.severity = _FakeWidget()
        self.source = _FakeWidget()
        self.copy_path = _FakeWidget()
        self.advice = _FakeWidget()
        self.detail = _FakeWidget()
        self.technical = _FakeWidget()
        self._row = None
        self.confirm = Mock(return_value=False)
        self.background = Mock()

    def selected(self):
        return self._row


class _SettingsHost(desktop_settings.SettingsPageMixin):
    def __init__(self, saved):
        self.closed = False
        self.busy = False
        self.saving_settings = False
        self.updating_settings = False
        self.saved_settings = saved
        self.dirty = 0
        self.gnome_active = False
        self.gnome_setup = False
        self.data_control = False
        self.process_draft = {}
        self.process_hint = _FakeWidget()
        self.result = _FakeWidget()
        self.options = {
            "watch_processes": _FakeWidget(active=saved["watch_processes"]),
            "inspect_maps": _FakeWidget(active=saved["inspect_maps"]),
            "pause_process": _FakeWidget(active=saved["pause_process"]),
            "auto_quarantine": _FakeWidget(active=saved["auto_quarantine"]),
            "immune_heal": _FakeWidget(active=saved["immune_heal"]),
            "bash_inspector": _FakeWidget(active=saved["bash_inspector"]),
        }
        self.setting_pages = {k: "Protection" for k in self.options}
        self.dirty_bars = {
            "Protection": (_FakeWidget(), _FakeWidget(), _FakeWidget(), _FakeWidget(), _FakeWidget()),
        }
        self.unsaved_marks = {"Protection": _FakeWidget()}
        self.nav = {"Protection": _FakeWidget()}
        self.confirm = Mock(return_value=False)
        self.background = Mock()


class TestDesktopAuthority(unittest.TestCase):
    def test_summarize_authority_snapshot_modes(self) -> None:
        ssh_info = {"inventory": {"sk_keys": ["k1"], "legacy_keys": ["l1", "l2"]}}
        st, dt = desktop_authority.summarize_authority_snapshot(
            {"mode": "fido2", "pubkey_sha256": "abcdef1234567890", "fido2_devices": ["/dev/hidraw0"]},
            ssh_info,
        )
        self.assertIn("abcdef123456", st)
        self.assertIn("1 hardware-backed", dt)
        self.assertIn("2 legacy", dt)

        st_fc, _ = desktop_authority.summarize_authority_snapshot({"mode": "fail_closed"}, {})
        self.assertIn("fail-closed", st_fc)

        st_pk, _ = desktop_authority.summarize_authority_snapshot({"mode": "polkit_fallback"}, {})
        self.assertIn("Polkit fallback", st_pk)

    def test_build_authority_card_uses_window_background(self) -> None:
        fake_panel, fake_row = _FakeWidget(), Mock()
        fake_btn = _FakeWidget()
        win = Mock()
        win.closed = False
        with patch.object(desktop_authority, "card", return_value=(fake_panel, fake_row)), \
             patch.object(desktop_authority, "box", return_value=_FakeWidget()), \
             patch.object(desktop_authority, "label", return_value=_FakeWidget()), \
             patch.object(desktop_authority, "put"), \
             patch.object(desktop_authority, "button", return_value=fake_btn):
            card = desktop_authority.build_authority_card(win)
        self.assertIs(card, fake_panel)


class TestDesktopNetwork(unittest.TestCase):
    def test_network_status_unavailable_and_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tool = Path(td) / "hearth-ctl"
            tool.write_bytes(b"")
            host = _NetHost(tool)
            host.network_status({"active": True, "unified": {"mode": "unavailable"}})
            self.assertIn("unavailable", host.network_title.text.lower())
            self.assertFalse(host.network_ready)

            host.network_status({
                "active": True,
                "unified": {"mode": "lsm", "profile": "strict", "control": True, "preview_count": 2},
            })
            self.assertIn("Strict", host.network_title.text)
            self.assertTrue(host.network_ready)
            self.assertTrue(host.apps_ready)
            self.assertIn("2 connection alerts", host.network_detail.text)

    def test_network_apps_ready_rejects_malformed_payloads(self) -> None:
        host = _NetHost(Path("/nonexistent/hearth-ctl"))
        for bad in (
            None,
            "{}",
            json.dumps([["short"]]),
            json.dumps([["Z" * 64, "app", 443, False, False, False, False, False, False]]),
            json.dumps([["a" * 64, "BAD_NAME", 443, False, False, False, False, False, False]]),
            json.dumps([["a" * 64, "app", 70000, False, False, False, False, False, False]]),
            json.dumps([["a" * 64, "app", 443, "yes", False, False, False, False, False]]),
        ):
            with self.subTest(bad=bad):
                host.network_apps_ready(bad)
                self.assertIn("Could not check app permissions", host.network_note.text)

        host.network_apps_ready("[]")
        self.assertIn("No managed apps", host.network_note.text)

    def test_policy_guards_and_reply_states(self) -> None:
        host = _NetHost(Path("/nonexistent/hearth-ctl"))
        host.policy_text.text = "x" * 60001
        host.network_preview()
        self.assertIn("too large", host.policy_result.text)

        host.policy_changed()
        self.assertIsNone(host.policy_checked)
        self.assertFalse(host.policy_try.sensitive)

        host.network_choice.active = "shadow"
        host.network_mode = "cgroup"
        host.network_change()
        self.assertIn("full kernel monitoring", host.network_note.text)

        host.network_action = "once"
        host.network_reply("bad-reply")
        self.assertIn("wasn’t confirmed", host.network_note.text)
        host.network_action = ""
        host.network_reply("confirmed")
        self.assertEqual(host.network_note.text, "Settings saved.")
        host.network_reply("restored")
        self.assertEqual(host.network_note.text, "Previous settings restored.")


class TestDesktopReview(unittest.TestCase):
    def test_deception_ack_read_write_and_validation(self) -> None:
        host = _ReviewHost()
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            with patch.object(events, "STATE", state):
                host._last_status_data = {"pid": 4242, "deception": {"major_count": 3}}
                host._write_deception_ack()
                ack_path = state / "deception.ack"
                self.assertTrue(ack_path.is_file())
                self.assertEqual(ack_path.stat().st_mode & 0o777, 0o600)
                self.assertTrue(host._deception_acknowledged({"pid": 4242, "audit": {"valid": True}}, {"major_count": 2}))
                self.assertFalse(host._deception_acknowledged({"pid": 4242, "audit": {"valid": False}}, {"major_count": 2}))
                self.assertFalse(host._deception_acknowledged({"pid": 4242, "audit": {"valid": True}}, {"major_count": 4}))
                self.assertFalse(host._deception_acknowledged({"pid": 9999, "audit": {"valid": True}}, {"major_count": 1}))

                # Symlink at ack path must fail closed.
                ack_path.unlink()
                target = state / "real.ack"
                target.write_text(json.dumps({"pid": 4242, "major_count": 3}), encoding="ascii")
                ack_path.symlink_to(target)
                self.assertIsNone(host._read_deception_ack())

                # Group-readable ack file must fail closed.
                ack_path.unlink()
                ack_path.write_text(json.dumps({"pid": 4242, "major_count": 3}), encoding="ascii")
                os.chmod(ack_path, 0o644)
                self.assertIsNone(host._read_deception_ack())

    def test_alert_count_and_action_guards(self) -> None:
        host = _ReviewHost()
        with patch.object(desktop_review.alloy, "tone"):
            host.update_alert_count(5, True, False, True)
        self.assertEqual(host.alert_count.text, "5")
        self.assertTrue(host.alert_count.visible)

        row_safe = ("2026-01-01T00:00:00Z", "match", "/tmp/a", "sig", "a" * 64, 7,
                    {"marked_safe": True, "quarantined": False, "scope": "", "rule_id": "clamav.match"})
        host._row = row_safe
        host.quarantine()
        host.dismiss_selected()
        host.decide()
        host.background.assert_not_called()


class TestDesktopSettings(unittest.TestCase):
    def _base_saved(self) -> dict:
        return {
            "watch_processes": True,
            "inspect_maps": True,
            "pause_process": False,
            "auto_quarantine": False,
            "immune_heal": False,
            "bash_inspector": False,
        }

    def test_settings_changed_tracks_dirty_and_child_round_trip(self) -> None:
        saved = self._base_saved()
        host = _SettingsHost(saved)
        with patch.object(preferences, "CHOICES", {}), \
             patch.object(desktop_settings.hearth_immune, "available", return_value=True):
            host.settings_changed()
            self.assertEqual(host.dirty, 0)
            host.options["watch_processes"].active = False
            host.settings_changed(source=host.options["watch_processes"])
            self.assertTrue(host.process_hint.visible)
            self.assertFalse(host.options["inspect_maps"].active)
            self.assertGreaterEqual(host.dirty, 1)
            # Turning watch_processes back on restores draft child state.
            host.options["watch_processes"].active = True
            host.settings_changed(source=host.options["watch_processes"])
            self.assertTrue(host.options["inspect_maps"].active)
            self.assertEqual(host.dirty, 0)

    def test_save_settings_rejects_inconsistent_and_unavailable_states(self) -> None:
        saved = self._base_saved()
        host = _SettingsHost(saved)
        with patch.object(preferences, "CHOICES", {}):
            host.saved_settings = None
            host.save_settings()
            self.assertEqual(host.result.text, preferences.MISMATCH)

            host.saved_settings = saved
            host.busy = True
            host.save_settings()
            self.assertIn("Wait for the current task", host.result.text)

            host.busy = False
            host.options["watch_processes"].active = False
            host.options["pause_process"].active = True
            host.save_settings()
            self.assertIn("Watch running apps", host.result.text)

            host.options["pause_process"].active = False
            host.options["immune_heal"].active = True
            host.save_settings()
            self.assertIn("active immune healing", host.result.text)

            host.options["watch_processes"].active = True
            host.options["immune_heal"].active = False
            host.options["auto_quarantine"].active = True
            with patch.object(desktop_settings, "response_root", return_value=None):
                host.save_settings()
            self.assertIn("eligible Downloads folder", host.result.text)

    def test_inspector_info_messages(self) -> None:
        host = _SettingsHost(self._base_saved())
        host.gnome_active = True
        self.assertIn("GNOME background checks are active", host.inspector_info())
        host.gnome_active = False
        with patch.object(desktop_settings.bash_inspector, "wayland", return_value=True), \
             patch.object(desktop_settings.bash_inspector, "session_watcher", return_value=False):
            self.assertIn("Wayland session", host.inspector_info())
        with patch.object(desktop_settings.bash_inspector, "wayland", return_value=False), \
             patch.object(desktop_settings.bash_inspector, "session_watcher", return_value=True):
            self.assertIn("sign-in", host.inspector_info())

    def test_bash_inspector_arch_message_matches_supported_arches(self) -> None:
        src = (Path(__file__).resolve().parents[2] / "src/desktop_ui/desktop_settings.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("Requires a 64-bit Intel or AMD computer.", src)
        for arch in ("x86_64", "aarch64", "riscv64", "ppc64le"):
            self.assertIn(f'"{arch}"', src)
        self.assertIn("Requires 64-bit Linux (x86_64, ARM64, RISC-V, or PPC64LE).", src)


if __name__ == "__main__":
    unittest.main()
