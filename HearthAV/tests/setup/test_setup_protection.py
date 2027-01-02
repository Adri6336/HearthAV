# SPDX-License-Identifier: GPL-2.0-only
"""Guided setup defaults and upgrades in a disposable, unprivileged account."""
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import bash_gnome
import bash_inspector
import events
import hearth_immune
import preferences
import scanner
import setup_desktop as setup


class Protection(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.state = self.home / ".local/state/hearthav-desktop"
        self.settings = self.state / preferences.NAME
        self.app = self.home / ".local/share/hearthav-desktop"
        self.entry = self.home / ".config/autostart/hearthav-bash-inspector.desktop"
        for change in (
            patch.dict(os.environ, HOME=str(self.home), DISPLAY="", WAYLAND_DISPLAY=""),
            patch.multiple(scanner, HOME=self.home, STATE=self.state, HERE=self.app, DESKTOP_INSTALL=True),
            patch.object(events, "STATE", self.state),
            patch.object(preferences, "STATE", self.state),
            patch.object(bash_inspector, "available", return_value=True),
            patch.object(hearth_immune, "available", return_value=True),
            patch.object(setup.platform, "machine", return_value="x86_64"),
        ):
            change.start()
            self.addCleanup(change.stop)

    def plan(self, watch=True, **flags):
        return setup.protection_plan(setup.Options(watch=watch), SimpleNamespace(**flags))

    def apply(self, profile):
        root = str(profile.root) if profile.quarantine or profile.pause else None
        preferences.apply_setup(profile.expected, profile.changes(), root)
        return preferences.read()

    def test_new_and_previously_unconfigured_monitors_get_all_choices(self):
        plan = self.plan()
        self.assertFalse(self.state.exists())
        self.assertFalse(self.entry.exists())
        self.assertEqual(plan.folder, "~/Downloads")
        self.assertIn("two scans", plan.describe())
        self.assertIn("copied text", plan.describe())
        self.assertIn("Active immune healing", plan.describe())
        self.assertEqual(preferences.read(), preferences.DEFAULTS)
        self.assertTrue(all((plan.enhanced, plan.inspector, plan.quarantine, plan.pause, plan.immune_heal)))
        self.assertEqual(self.apply(plan), preferences.ENHANCED | dict(
            bash_inspector=True, auto_quarantine=True, pause_process=True, immune_heal=True))
        self.assertTrue(self.entry.is_file())
        self.assertTrue((self.state / "immune" / "baseline" / "baseline_manifest.json").is_file())
        self.assertEqual(self.settings.stat().st_mode & 0o777, 0o600)
        stamp = self.settings.stat().st_ino
        self.assertEqual(self.apply(self.plan()), preferences.read())
        self.assertEqual(self.settings.stat().st_ino, stamp)

    def test_manual_and_explicit_refusals_survive_an_update(self):
        for flags in (dict(scanner_only=True), dict(no_autostart=True),
                      dict(enhanced=False, inspector=False, auto_quarantine=False,
                           pause_process=False, immune_heal=False)):
            self.assertEqual(self.plan(**flags).describe(), "")
        self.assertEqual(self.plan(watch=False).describe(), "")
        self.assertFalse(self.plan(immune_heal=False).immune_heal)
        self.assertEqual(self.apply(self.plan(scanner_only=True)), preferences.DEFAULTS)
        self.assertTrue(self.settings.exists())
        self.assertEqual(self.plan().describe(), "")
        self.assertFalse(self.entry.exists())

    def test_upgrade_preserves_custom_settings_and_can_change_a_single_switch(self):
        self.apply(self.plan())
        with closing(events.Log()) as log:
            prefs = preferences.save(dict(energy="economy", browser_watch=False,
                                          pause_process=False, immune_heal=False), log)
        plan = self.plan(inspector=False)
        self.assertFalse(plan.enhanced or plan.pause or plan.immune_heal)
        self.assertTrue(plan.quarantine)
        self.assertEqual(self.apply(plan), prefs | dict(bash_inspector=False))
        self.assertFalse(self.entry.exists())
        self.assertFalse(self.plan().inspector)
        self.assertFalse(self.plan().immune_heal)

    def test_stale_settings_or_downloads_cannot_authorize_new_actions(self):
        plan = self.plan()
        with patch.object(scanner, "response_root", return_value=self.home / "Other"):
            with self.assertRaisesRegex(ValueError, "folder changed"):
                self.apply(plan)
        with closing(events.Log()) as log:
            preferences.save(dict(sensitivity="cautious"), log)
        with self.assertRaisesRegex(ValueError, "Settings changed"):
            self.apply(plan)
        self.assertFalse(self.entry.exists())
        self.assertFalse(preferences.read()["auto_quarantine"])

    def test_tampered_choices_are_not_reauthorized_by_setup(self):
        self.apply(self.plan(inspector=False, immune_heal=False))
        tampered = preferences.read() | dict(bash_inspector=True, immune_heal=True)
        self.settings.write_text(json.dumps(tampered))
        with self.assertRaisesRegex(ValueError, "could not be verified"):
            self.apply(self.plan())
        self.assertFalse(self.entry.exists())
        self.settings.chmod(0o644)
        with self.assertRaises((ValueError, OSError)):
            self.plan()

    def test_unavailable_features_are_never_preselected(self):
        with patch.object(scanner, "response_root", return_value=None), \
             patch.object(setup.platform, "machine", return_value="aarch64"):
            plan = self.plan(inspector=True, auto_quarantine=True, pause_process=True)
            self.assertFalse(plan.pause or plan.quarantine)
            self.assertTrue(plan.inspector and plan.enhanced and plan.immune_heal)
        for arch in ("ppc64le", "riscv64"):
            with patch.object(setup.platform, "machine", return_value=arch):
                self.assertTrue(self.plan(inspector=True).can_inspect)
        with patch.object(setup.platform, "machine", return_value="armv7l"):
            plan_arm32 = self.plan(inspector=True, immune_heal=True)
            self.assertFalse(plan_arm32.can_inspect or plan_arm32.inspector or plan_arm32.immune_heal)
        with patch.object(scanner, "DESKTOP_INSTALL", False), self.assertRaises(ValueError):
            self.apply(self.plan())
        with patch.object(bash_inspector, "available", return_value=False), self.assertRaises(ValueError):
            self.apply(self.plan())
        with patch.object(hearth_immune, "available", return_value=False), self.assertRaises(ValueError):
            self.apply(self.plan())
        self.assertFalse(self.settings.exists())

    def test_failed_save_still_updates_existing_bridge_without_enabling_it(self):
        options = setup.Options(watch=True, protection=self.plan())
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("setup", 90)), \
             patch.object(bash_gnome, "refresh", return_value=("updated", False)) as refresh, \
             patch.object(subprocess, "Popen") as start:
            setup.apply_protection(Mock(), options)
        refresh.assert_called_once_with(preview=True, enable=False, add=False)
        start.assert_not_called()
        self.assertTrue(options.warnings)
        self.assertEqual(options.notes, ["updated"])

    def test_extension_failure_does_not_mask_a_successful_scanner_update(self):
        options = setup.Options(watch=True, protection=self.plan())
        with patch.object(subprocess, "run") as save, patch.object(bash_gnome, "gnome_wayland", return_value=True), \
             patch.object(bash_gnome, "refresh", side_effect=ValueError) as refresh:
            setup.apply_protection(Mock(), options)
        sent = json.loads(save.call_args.kwargs["input"])
        self.assertEqual(sent["root"], str(self.home / "Downloads"))
        self.assertEqual(sent["changes"], options.protection.changes())
        refresh.assert_called_once_with(preview=True, enable=True, add=True)
        self.assertIn("extension", options.warnings[0])
