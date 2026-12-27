# SPDX-License-Identifier: GPL-2.0-only
"""The source launcher must not silently select an older adjacent installer."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import desktop_themes
import guard
import portable
import voices


class PortableReport(unittest.TestCase):
    def probe(self, loader=None):
        repository = SimpleNamespace(
            Gtk=SimpleNamespace(get_major_version=lambda: 3),
            GdkPixbuf=SimpleNamespace(Pixbuf=SimpleNamespace(new_from_file_at_scale=loader)),
            GLib=SimpleNamespace(Error=OSError),
        )
        gi = SimpleNamespace(require_version=Mock(), repository=repository) if loader else None
        with patch.dict(sys.modules, {"gi": gi, "gi.repository": repository}), \
                patch("ctypes.CDLL") as libc, patch.object(portable, "seccomp_mode", return_value=0), \
                patch.object(portable, "memory_snapshot",
                             return_value={"available_mib": 4096, "visible_cgroup_max_mib": None}), \
                patch.object(Path, "is_dir", return_value=True), \
                patch.object(portable.shutil, "which", return_value=None):
            libc.return_value.syscall.return_value = 3
            return portable.report()

    def test_gtk_and_actual_application_icon_are_distinct(self):
        loader = Mock()
        info = self.probe(loader)
        self.assertTrue(info["gtk"])
        self.assertTrue(info["svg_icon"])
        loader.assert_called_once_with(str(ROOT / "system/hearthav.svg"), 32, -1, True)
        loader.side_effect = OSError("no SVG loader")
        info = self.probe(loader)
        self.assertTrue(info["gtk"])
        self.assertFalse(info["svg_icon"])

    def test_no_gi_still_reports_command_line_prerequisites(self):
        info = self.probe()
        self.assertFalse(info["gtk"])
        self.assertFalse(info["svg_icon"])
        self.assertIn("compiler", info)


class SourceBundle(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.source = self.home / "Hearth AV"
        self.bundle = self.home / "HearthAV-Setup.run"
        portable.stage(self.source)
        for name in ("install.sh", "setup_desktop.py", "setup_bootloader.py", "setup_deb.py", "setup_plan.py", "setup_platform.py", "setup_selfprotect.py", "installer_tui_term.py", "setup_ui.py", "setup_core.py", "setup_apt.py", "setup_rollback.py",
                     "gate_eligibility.py", "steam.py", "freshclam_status.py", "rescue_iso.py", "crossview_snap.py", "build-setup.py", "system/orbit.wav"):
            shutil.copyfile(portable.source_path(name), self.source / name)
        subprocess.run([sys.executable, "-IB", self.source / "build-setup.py", self.bundle],
                       check=True, cwd="/", env={"HOME": str(self.home)})

    def launch(self, script=None):
        return subprocess.run(["/bin/sh", script or self.source / "install.sh", "--version"],
                              capture_output=True, env={"HOME": str(self.home)}, cwd="/", timeout=15)

    def test_current_bundle_and_stale_checkout(self):
        direct = self.launch(self.bundle)
        self.assertEqual(direct.returncode, 0, direct.stderr)
        self.assertTrue(direct.stdout.startswith(b"HearthAV "))
        matched = self.launch()
        self.assertEqual(matched.returncode, 0, matched.stderr)
        self.assertEqual(matched.stdout, direct.stdout)
        with (self.source / "scanner.py").open("a") as source:
            source.write("\n# newer scanner\n")
        stale = self.launch()
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn(b"build-release.sh", stale.stderr)
        self.assertEqual(self.launch(self.bundle).stdout, direct.stdout)

    def test_legacy_and_unreadable_archives_cannot_run(self):
        with zipfile.ZipFile(self.bundle, "a") as legacy:
            legacy.comment = b""
        self.assertNotEqual(self.launch().returncode, 0)
        self.bundle.write_bytes(b"#!/bin/sh\necho unexpected\n")
        damaged = self.launch()
        self.assertNotEqual(damaged.returncode, 0)
        self.assertNotIn(b"unexpected", damaged.stdout)
        self.assertNotIn(b"Traceback", damaged.stderr)

    def test_personalization_ships_in_all_desktop_layouts(self):
        files = {"desktop_appearance.py", "desktop_choices.py", "desktop_themes.py",
                 "voices.py", "system/voices.zip"}
        files.update(f"system/scene-{key}.jpg" for key in desktop_themes.THEMES)
        files.update("system/" + voices.archive_for(key).name for key in voices.BANKS if key != "off")
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in files:
                self.assertEqual(guard.SOURCES[f"{guard.LIB}/{Path(name).name}"], name)
                self.assertLessEqual((self.source / name).stat().st_size, guard.MAX, name)
                self.assertIn(name, portable.sources())
                self.assertEqual((self.source / name).read_bytes(), portable.source_path(name).read_bytes())
                self.assertEqual(bundle.read(name), (self.source / name).read_bytes())
            self.assertFalse(any("theme_design" in name or name.endswith(".blend") for name in bundle.namelist()))

    def test_orbit_is_a_checked_installer_only_input(self):
        name = "system/orbit.wav"
        self.assertNotIn(name, portable.sources())
        with zipfile.ZipFile(self.bundle) as bundle:
            self.assertEqual(bundle.read(name), (ROOT/name).read_bytes())
        (self.source/name).write_bytes(b"changed")
        self.assertNotEqual(self.launch().returncode, 0)

    def test_gate_eligibility_helper_is_bundled_without_portable_shipping(self):
        name = "gate_eligibility.py"
        self.assertNotIn(name, portable.sources())
        with zipfile.ZipFile(self.bundle) as bundle:
            self.assertEqual(bundle.read(name), _paths.source_path(name).read_bytes())

    def test_hearthsetup_v1_helpers_are_bundled_without_portable_shipping(self):
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in ("setup_platform.py", "setup_selfprotect.py", "installer_tui_term.py"):
                self.assertNotIn(name, portable.sources())
                self.assertEqual(bundle.read(name), _paths.source_path(name).read_bytes())

    def test_quiet_shield_v1_artifacts_ship_in_all_layouts(self):
        import runpy
        inventory = runpy.run_path(str(ROOT / "packaging/release-sign.py"))["inventory"]()
        self.assertIn("HearthAV/system/90-hearthav-quiet-shield.conf", inventory)
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in ("system/90-hearthav-quiet-shield.conf", "deception_decoys.py", "hearth_immune_ipc.py"):
                self.assertEqual(guard.SOURCES[f"{guard.LIB}/{Path(name).name}"], name)
                self.assertIn(name, portable.sources())
                self.assertEqual(bundle.read(name), portable.source_path(name).read_bytes())

    def test_silent_silicon_v1_artifacts_ship_in_all_layouts(self):
        import runpy
        inventory = runpy.run_path(str(ROOT / "packaging/release-sign.py"))["inventory"]()
        self.assertIn("HearthAV/system/org.hearthav.authority.policy", inventory)
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in (
                "system/org.hearthav.authority.policy",
                "authority_gate.py",
                "ssh_sk_migrate.py",
                "desktop_authority.py",
                "tpm2_lsk.py",
            ):
                self.assertEqual(guard.SOURCES[f"{guard.LIB}/{Path(name).name}"], name)
                self.assertIn(name, portable.sources())
                self.assertEqual(bundle.read(name), portable.source_path(name).read_bytes())

    def test_hearthproc_v1_artifacts_ship_in_all_layouts(self):
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in (
                "proc_inspect_rules.py",
                "proc_inspect_vocab.py",
                "proc_inspect.py",
                "desktop_processes.py",
            ):
                self.assertEqual(guard.SOURCES[f"{guard.LIB}/{Path(name).name}"], name)
                self.assertIn(name, portable.sources())
                self.assertEqual(bundle.read(name), portable.source_path(name).read_bytes())
