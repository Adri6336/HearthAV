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
        self.assertIn("HearthAV/system/org.hearthav.control.policy", inventory)
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in (
                "system/org.hearthav.authority.policy",
                "system/org.hearthav.control.policy",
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

    def test_hearthrescue_v2_artifacts_ship_in_all_layouts(self):
        import importlib.util
        import recovery
        import runpy

        inventory = runpy.run_path(str(ROOT / "packaging/release-sign.py"))["inventory"]()
        spec = importlib.util.spec_from_file_location("build_setup_test", ROOT / "packaging/build-setup.py")
        build_setup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build_setup)

        with zipfile.ZipFile(self.bundle) as bundle:
            self.assertEqual(guard.SOURCES[f"{guard.LIB}/rescue_power_therm.py"], "rescue_power_therm.py")
            self.assertIn("rescue_power_therm.py", portable.sources())
            self.assertIn("rescue_power_therm.py", recovery.RUNTIME)
            self.assertEqual(bundle.read("rescue_power_therm.py"), portable.source_path("rescue_power_therm.py").read_bytes())
            self.assertIn("HearthAV/src/offline_rescue/rescue_power_therm.py", inventory)

            for name in ("rescue_provenance.py", "rescue_pipeline.py"):
                self.assertIn(name, recovery.RUNTIME)
                self.assertIn(name, build_setup.OFFLINE_BUILD_FILES)
                self.assertIn(f"HearthAV/src/offline_rescue/{name}", inventory)

            for name in ("crossview_snap.py", "tpm2_lsk.py"):
                self.assertIn(name, build_setup.OFFLINE_BUILD_FILES)
                self.assertIn(f"HearthAV/src/offline_rescue/{name}", inventory)
                self.assertEqual(bundle.read(name), portable.source_path(name).read_bytes())

        if shutil.which("dpkg-deb"):
            import lzma
            import tarfile
            bo_spec = importlib.util.spec_from_file_location("build_offline_test", ROOT / "packaging/build-offline.py")
            build_offline = importlib.util.module_from_spec(bo_spec)
            bo_spec.loader.exec_module(build_offline)
            with tempfile.TemporaryDirectory() as tmp:
                deb = Path(tmp) / "HearthAV-Offline-amd64.deb"
                build_offline.build(deb)
                raw = deb.read_bytes()
                build_setup._verify_offline_deb_contents(raw)
                with self.assertRaises((ValueError, lzma.LZMAError, tarfile.TarError)):
                    tampered = bytearray(raw)
                    tampered[-1] ^= 0xFF
                    build_setup._verify_offline_deb_contents(bytes(tampered))

    def test_hearthprobe_deep_v1_artifacts_ship_in_all_layouts(self):
        import recovery
        import runpy

        inventory = runpy.run_path(str(ROOT / "packaging/release-sign.py"))["inventory"]()
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in (
                "hearthprobe_deep_rules.py",
                "hearthprobe_deep_stream.py",
                "hearthprobe_deep.py",
            ):
                self.assertEqual(guard.SOURCES[f"{guard.LIB}/{name}"], name)
                self.assertIn(name, portable.sources())
                self.assertIn(name, recovery.RUNTIME)
                self.assertIn(f"HearthAV/src/scanning/{name}", inventory)
                self.assertEqual(bundle.read(name), portable.source_path(name).read_bytes())

    def test_hearthmesh_v2_artifacts_ship_in_all_layouts(self):
        import runpy

        inventory = runpy.run_path(str(ROOT / "packaging/release-sign.py"))["inventory"]()
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in (
                "hearth_mesh_rules.py",
                "hearth_mesh_bridge.py",
                "hearth_mesh.py",
            ):
                self.assertEqual(guard.SOURCES[f"{guard.LIB}/{name}"], name)
                self.assertIn(name, portable.sources())
                self.assertIn(f"HearthAV/src/monitoring/{name}", inventory)
                self.assertEqual(bundle.read(name), portable.source_path(name).read_bytes())
        hearthd_unit = (ROOT / "core/system/hearthd.service").read_text(encoding="utf-8")
        self.assertIn("WatchdogSec=30s", hearthd_unit)

    def test_lunatui_v1_artifacts_ship_in_all_layouts(self):
        import runpy

        inventory = runpy.run_path(str(ROOT / "packaging/release-sign.py"))["inventory"]()
        for name in (
            "installer_tui_term.py",
            "installer_tui_luna.py",
            "installer_tui_compositor.py",
            "installer_tui_wm.py",
            "installer_tui_session.py",
            "installer_tui.py",
        ):
            self.assertIn(f"HearthAV/src/desktop_ui/{name}", inventory)
        with zipfile.ZipFile(self.bundle) as bundle:
            self.assertEqual(
                bundle.read("installer_tui_term.py"),
                portable.source_path("installer_tui_term.py").read_bytes(),
            )

    def test_hearthscale_v1_artifacts_ship_in_all_layouts(self):
        import recovery
        import runpy

        inventory = runpy.run_path(str(ROOT / "packaging/release-sign.py"))["inventory"]()
        lib_cache = (ROOT / "packaging/installer/lib_cache.sh").read_text(encoding="utf-8")
        installer_sh = (ROOT.parent / "install-hearthav.sh").read_text(encoding="utf-8")
        with zipfile.ZipFile(self.bundle) as bundle:
            for rel, name in (
                ("src/audit_policy/shipping_manifest.json", "shipping_manifest.json"),
                ("src/audit_policy/state_fs.py", "state_fs.py"),
            ):
                self.assertEqual(guard.SOURCES[f"{guard.LIB}/{name}"], name)
                self.assertIn(name, portable.sources())
                self.assertIn(f"HearthAV/{rel}", inventory)
                self.assertIn(rel, lib_cache)
                self.assertIn(rel, installer_sh)
                self.assertEqual(bundle.read(name), portable.source_path(name).read_bytes())
            self.assertIn("state_fs.py", recovery.RUNTIME)
            self.assertIn("setup_stage.py", portable.sources())
            self.assertIn("HearthAV/src/setup/setup_stage.py", inventory)
            self.assertIn("src/setup/setup_stage.py", lib_cache)
            self.assertIn("src/setup/setup_stage.py", installer_sh)
            self.assertEqual(bundle.read("setup_stage.py"), portable.source_path("setup_stage.py").read_bytes())

    def test_hearthaudit_v1_artifacts_and_remediations_wired(self):
        lib_cache = (ROOT / "packaging/installer/lib_cache.sh").read_text(encoding="utf-8")
        check_source = (ROOT / "packaging/check-source.py").read_text(encoding="utf-8")
        with zipfile.ZipFile(self.bundle) as bundle:
            for name in ("hearthshell_words.py", "offline_report.py"):
                self.assertEqual(guard.SOURCES[f"{guard.LIB}/{name}"], name)
                self.assertIn(name, portable.sources())
                self.assertEqual(bundle.read(name), portable.source_path(name).read_bytes())
        self.assertIn("offline_report.py", lib_cache)
        self.assertIn("hearthaudit.py", check_source)
        self.assertIn("audit_lab", check_source)
        self.assertTrue((ROOT / "tools/hearthaudit.py").is_file())
        self.assertTrue((ROOT / "tools/audit_lab/catalog.json").is_file())

    def test_source_check_stages_only_required_inputs_outside_the_bundle(self):
        import runpy

        checker = runpy.run_path(str(ROOT / "packaging/check-source.py"))
        scratch = self.home / "test-checkout"
        work = scratch / "HearthAV"
        work.mkdir(parents=True)
        checker["_stage_test_inputs"](work)
        expected = {
            "HearthAV/docs/subsystems.json",
            "research/old/offline_boot/blue/hearthboot_crossview.py",
            "research/offline_rescue_v2/corpus/rescue_v2_corpus.json",
        }
        staged = {p.relative_to(scratch).as_posix() for p in scratch.rglob("*") if p.is_file()}
        self.assertEqual(staged, expected)
        with zipfile.ZipFile(self.bundle) as bundle:
            packaged = {Path(path).name for path in bundle.namelist()}
        for relative in expected:
            self.assertEqual((scratch / relative).read_bytes(), (ROOT.parent / relative).read_bytes())
            self.assertNotIn(Path(relative).name, packaged)
