#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Temporary package trees and simulated maintenance. No real systemd or dpkg calls."""
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import installer

MONITOR = "hearthav-monitor@alice.service"
GATE = "hearthav-lsm@alice.service"
OTHER = "hearthav-lsm@other.service"
TEMPLATE = "usr/lib/systemd/system/hearthav-lsm@.service"


def load(path):
    spec = importlib.util.spec_from_file_location("fixture_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Temporary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.mock(subprocess, "run", side_effect=AssertionError("Unexpected process"))

    def mock(self, obj, name, **kwargs):
        change = patch.object(obj, name, **kwargs)
        self.addCleanup(change.stop)
        return change.start()


class Packages(Temporary):
    def setUp(self):
        super().setUp()
        self.source = self.root / "source"
        self.source.mkdir()
        self.stage = self.root / "installed"
        self.flag = self.source / guard.LSM_FLAG
        shutil.copyfile(_paths.source_path("guard.py"), self.source / "guard.py")
        shutil.copyfile(_paths.source_path("shipping_manifest.json"), self.source / "shipping_manifest.json")
        shutil.copyfile(ROOT / "packaging/package.py", self.source / "package.py")

    def build_inputs(self, optional):
        if optional:
            self.flag.write_bytes(b"1\n")
        policy = load(self.source / "guard.py")
        with patch.dict(sys.modules, {"guard": policy}):
            build = load(self.source / "package.py")
        for src in policy.SOURCES.values():
            path = self.source / src
            if path.exists():
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            # Stand-in ELF files check the package layout only. No helper runs.
            original = "prebuilt/hearth-engine" if src in ("hearth-gate", "hearth-desk") else src
            shutil.copyfile(_paths.source_path(original), path)
        return policy, build

    def verified(self, policy):
        return policy.verify(self.stage, os.getuid())["ok"]

    def assert_optional_caches(self, policy):
        """Keep authenticated source coverage independent of optional cache selection."""
        modules = {
            "scanner", "scan_files", "scan_preflight", "inspection", "mountpolicy", "events",
            "decisions", "ledger", "preservation", "intake_policy", "vault", "notify",
            "preferences_store", "preferences", *policy.IMMUNE_MODULES,
        }
        tag = sys.implementation.cache_tag
        prefix = policy.LIB + "/__pycache__"
        self.assertEqual(policy.BYTECODE, {
            f"{prefix}/{module}.{tag}.pyc": f"{policy.LIB}/{module}.py" for module in modules
        })
        hashes = json.loads((self.stage / policy.MANIFEST).read_bytes())["sha256"]
        for module in policy.SHELL_MODULES:
            source = f"{policy.LIB}/{module}.py"
            self.assertEqual(hashes[source], policy.sha((self.stage / source).read_bytes()))
        # A real checked-hash cache from a prior installation must still be refused.
        shell = self.stage / policy.LIB / "hearthshell_gate.py"
        cache = Path(importlib.util.cache_from_source(str(shell)))
        for stale in (cache, cache.with_name("hearthshell_gate.cpython-399.pyc")):
            self.assertFalse(stale.exists())
            py_compile.compile(str(shell), cfile=str(stale), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
            result = policy.verify(self.stage, os.getuid())
            self.assertFalse(result["ok"])
            self.assertIn({"path": prefix, "cause": "unexpected_entries"}, result["failures"])
            stale.unlink()
            self.assertTrue(self.verified(policy))

    @unittest.skipUnless(sys.implementation.cache_tag == "cpython-310", "Optional site targets Python 3.10")
    def test_system_gate_inventory_and_python_option(self):
        shutil.copytree(ROOT/"confinement/exec-gate", self.source/"confinement/exec-gate")
        shutil.copytree(ROOT/"confinement/python-policy", self.source/"confinement/python-policy")
        # Stand-in ELF objects check file inventory only. The VM builds and
        # exercises the actual helper and interpreter extension.
        shutil.copyfile(ROOT/"prebuilt/hearth-engine", self.source/guard.SITE_SO)
        _, orphan = self.build_inputs(False)
        with self.assertRaisesRegex(ValueError, "execution gate"):
            orphan.files()
        shutil.copyfile(ROOT/"prebuilt/hearth-engine", self.source/"hearth-exec-gate")
        policy, build = self.build_inputs(False)
        self.assertTrue(policy.SYSTEM and policy.SYSTEM_PYTHON)
        self.assertFalse(any("wants/"+policy.EXEC_GATE in key for key in policy.LINKS))
        build.stage(self.stage)
        self.assertTrue(self.verified(policy))
        self.assert_optional_caches(policy)
        for name in (guard.EXEC_UNIT, guard.SITE_FILE, guard.LIB+"/"+guard.SITE_SO, guard.LIB+"/hearth-exec-gate"):
            path = self.stage/name
            original = path.read_bytes()
            path.write_bytes(original+b"x")
            self.assertFalse(self.verified(policy))
            path.write_bytes(original)
        self.assertTrue(self.verified(policy))
        startup = self.source/policy.SOURCES[guard.SITE_FILE]
        startup.write_bytes(startup.read_bytes()+b"\n")
        with self.assertRaisesRegex(ValueError, "site bootstrap"):
            build.files()
        with self.subTest("linked gate"):
            alias = self.source/"alias"
            os.link(self.source/"hearth-exec-gate", alias)
            with self.assertRaisesRegex(ValueError, "Unexpected link"):
                build.files()
            alias.unlink()
        (self.source/guard.SITE_SO).unlink()
        with self.assertRaisesRegex(ValueError, "execution gate"):
            build.files()
        native, build = self.build_inputs(False)
        self.assertTrue(native.SYSTEM)
        self.assertFalse(native.SYSTEM_PYTHON)
        self.assertFalse(native.BYTECODE)
        self.assertNotIn(guard.SITE_FILE, build.files()[0])
        _, mixed = self.build_inputs(True)
        with self.assertRaisesRegex(ValueError, "execution gate"):
            mixed.files()

    @unittest.skipUnless(sys.implementation.cache_tag == "cpython-310", "Session targets Python 3.10")
    def test_session_inventory_and_template(self):
        shutil.copytree(ROOT/"confinement/apparmor", self.source/"confinement/apparmor")
        generator = load(self.source/"confinement/apparmor/profile.py")
        marker = self.source/guard.SESSION_PROFILE
        raw = generator.render("alice")
        marker.write_bytes(raw)
        # Exercise the package validation using the rebuilt native binary
        # as a stand-in for this edition's separate Python executable.
        shutil.copyfile(ROOT/"prebuilt/hearth-engine", self.source/"hearth-python3")
        policy, build = self.build_inputs(False)
        self.assertTrue(policy.SESSION)
        self.assertFalse(policy.LSM)
        self.assertEqual(build.session_account(raw), "alice")
        self.assertIn("apparmor", build.DEPENDENCIES)
        self.assertFalse(any(k.startswith("etc/apparmor") for k in policy.SOURCES))
        build.stage(self.stage)
        self.assertTrue(self.verified(policy))
        self.assert_optional_caches(policy)
        alias = self.stage/(policy.SESSION_PYTHON+".10")
        self.assertEqual(os.readlink(alias), "python3")
        alias.unlink()
        alias.symlink_to("/usr/bin/python3")
        self.assertFalse(self.verified(policy))
        alias.unlink()
        alias.symlink_to("python3")
        for path in (policy.SESSION_COMMAND, policy.SESSION_PYTHON, policy.LIB+"/"+policy.SESSION_PROFILE):
            target = self.stage/path
            data = target.read_bytes()
            target.write_bytes(data+b"\n")
            self.assertFalse(self.verified(policy))
            target.write_bytes(data)
        extra = (self.stage/policy.SESSION_PYTHON).with_name("extra")
        extra.touch()
        self.assertFalse(self.verified(policy))
        extra.unlink()
        self.assertTrue(self.verified(policy))
        for malformed in (b"", raw+b"\n", raw.replace(b"alice", b"root"),
                          raw.replace(b"alice", b"bad/name"), raw.replace(b"deny ", b"")):
            marker.write_bytes(malformed)
            with self.assertRaises(ValueError):
                build.files()
        marker.unlink()
        with self.assertRaises(ValueError):
            build.files()
        marker.write_bytes(raw)
        mixed_policy, mixed_build = self.build_inputs(True)
        self.assertTrue(mixed_policy.LSM and mixed_policy.SESSION)
        with self.assertRaisesRegex(ValueError, "separate optional builds"):
            mixed_build.files()

    @unittest.skipUnless(sys.implementation.cache_tag == "cpython-310", "Optional edition targets Python 3.10")
    def test_checked_bytecode_and_directory_are_verified(self):
        policy, build = self.build_inputs(True)
        build.stage(self.stage)
        self.assert_optional_caches(policy)
        self.assertTrue(policy.BYTECODE)
        built = build.files()[0]
        for dest, source in policy.BYTECODE.items():
            cache = self.stage/dest
            data = cache.read_bytes()
            self.assertEqual(data[:4], importlib.util.MAGIC_NUMBER)
            self.assertEqual(data[4:8], (3).to_bytes(4, "little"))
            self.assertEqual(data[8:16], importlib.util.source_hash((self.stage/source).read_bytes()))
            self.assertEqual(built[dest], data)
        cache.write_bytes(data[:-1])
        self.assertFalse(self.verified(policy))
        cache.write_bytes(data)
        cache.with_name("extra.pyc").touch()
        self.assertFalse(self.verified(policy))

    @unittest.skipUnless(sys.implementation.cache_tag == "cpython-310", "Optional edition targets Python 3.10")
    def test_optional_inventory_protects_marker_helpers_and_template(self):
        policy, build = self.build_inputs(True)
        self.assertTrue(policy.LSM)
        self.assertTrue({"libelf1", "zlib1g", "libpython3.10"} <= build.DEPENDENCIES.keys())
        self.assertFalse(any("hearthav-lsm@" in name for name in policy.LINKS))
        build.stage(self.stage)
        self.assertTrue(self.verified(policy))
        helpers = self.stage / policy.LSM_LIB
        self.assertEqual({p.name for p in helpers.iterdir()}, {"hearth-gate", "hearth-desk"})
        for target in (helpers / "hearth-gate", helpers / "hearth-desk", self.stage / TEMPLATE):
            before = target.read_bytes()
            target.write_bytes(before + b"\n")
            self.assertFalse(self.verified(policy))
            target.write_bytes(before)
        extra = helpers / "unexpected"
        extra.touch()
        self.assertFalse(self.verified(policy))
        extra.unlink()
        self.assertTrue(self.verified(policy))
        marker = self.stage / policy.LIB / policy.LSM_FLAG
        marker.unlink()
        self.assertFalse(self.verified(policy))
        # Reimport without a marker, as a new process would after removal.
        self.assertFalse(self.verified(load(marker.with_name("guard.py"))))

    @unittest.skipUnless(sys.implementation.cache_tag == "cpython-310", "Optional edition targets Python 3.10")
    def test_unknown_marker_version_rejected_even_if_listed_in_manifest(self):
        policy, build = self.build_inputs(True)
        build.stage(self.stage)
        marker = policy.LIB + "/" + policy.LSM_FLAG
        (self.stage / marker).write_bytes(b"2\n")
        manifest = self.stage / policy.MANIFEST
        data = json.loads(manifest.read_bytes())
        data["sha256"][marker] = policy.sha(b"2\n")
        manifest.write_text(policy.canonical(data))
        self.assertFalse(self.verified(policy))

    def test_build_refuses_missing_malformed_linked_or_special_flags(self):
        _, build = self.build_inputs(True)
        self.flag.unlink()
        with self.assertRaises(ValueError):
            build.files()
        for value in (b"", b"0\n", b"1", b"1\n\n"):
            self.flag.write_bytes(value)
            with self.assertRaises(ValueError):
                build.files()
        self.flag.unlink()
        reference = self.root / "marker"
        reference.write_bytes(b"1\n")
        for create in (lambda: self.flag.symlink_to(reference),
                       lambda: os.link(reference, self.flag), lambda: os.mkfifo(self.flag)):
            create()
            with self.assertRaises(ValueError):
                build.files()
            self.flag.unlink()

    def test_standard_edition_rejects_orphaned_optional_files(self):
        policy, build = self.build_inputs(False)
        self.assertFalse(policy.LSM)
        self.assertNotIn("libpython3.10", build.DEPENDENCIES)
        self.assertNotIn(b"python3 (<<", build.CONTROL)
        build.stage(self.stage)
        self.assertTrue(self.verified(policy))
        directory = self.stage / policy.LSM_LIB
        directory.mkdir(mode=0o755)
        self.assertTrue(self.verified(policy))
        helper = directory / "hearth-gate"
        helper.touch()
        self.assertFalse(self.verified(policy))
        helper.unlink()
        unit = self.stage / TEMPLATE
        unit.touch()
        self.assertFalse(self.verified(policy))
        unit.unlink()
        self.flag.write_bytes(b"1\n")
        with self.assertRaises(ValueError):
            build.files()

    def test_optional_build_must_match_the_pinned_runtime(self):
        policy, build = self.build_inputs(True)
        self.assertTrue(policy.BYTECODE)
        self.assertTrue(all(path.endswith(".cpython-310.pyc") for path in policy.BYTECODE))
        for tag in ("cpython-311", "cpython-312", "cpython-313", "cpython-314", None):
            with self.subTest(tag=tag), patch.object(sys.implementation, "cache_tag", tag), \
                    self.assertRaisesRegex(ValueError, "CPython 3.10"):
                build.files()
        self.assertIn(b"python3 (>= 3.10)", build.CONTROL)
        self.assertIn(b"python3 (<< 3.11)", build.CONTROL)


class Maintenance(Temporary):
    def setUp(self):
        super().setUp()
        self.mock(guard, "WANTS", new=self.root)
        self.mock(guard, "OPTIONAL", new=("shield", "input"))
        self.mock(installer, "check_prefixes")
        self.mock(installer, "guard_identity")
        self.mock(os.path, "lexists", return_value=False)
        self.service = self.mock(installer, "run", side_effect=self.query)
        self.admin = self.mock(installer, "admin")
        self.session = self.mock(installer, "session")
        self.enabled = ""
        self.loaded = ""
        self.enrolled = "inactive"

    def query(self, *args, **kw):
        self.assertEqual(args[0], installer.SYSTEMCTL)
        if "is-active" in args:
            return self.enrolled if args[-1] == GATE else "inactive"
        self.assertIn("--system", args)
        if "list-unit-files" in args:
            self.assertIn("--state=enabled,enabled-runtime", args)
            self.assertEqual(args[-1], "list-unit-files")
            return self.enabled
        self.assertEqual(args[-1], "hearthav-lsm@*.service")
        self.assertIn(guard.EXEC_GATE, args)
        self.assertIn("list-units", args)
        self.assertIn("--all", args)
        return self.loaded

    def test_systemd_249_without_optional_unit_files(self):
        self.enabled = "hearthav-guard.service enabled enabled\nother.service enabled-runtime disabled"
        installer.inventory(MONITOR, "4.0.0")
        self.enabled += "\n" + OTHER + " enabled-runtime disabled"
        with self.assertRaisesRegex(ValueError, "LSM"):
            installer.inventory(MONITOR, "4.0.0")
        self.enabled = "unreadable"
        with self.assertRaisesRegex(ValueError, "determine"):
            installer.check_gates_stopped()
        self.admin.assert_not_called()

    def test_standard_installer_detects_old_or_current_gate(self):
        for version in ("3.0.0", "4.0.0", "4.1.0~rc2~dev6.1", "4.1.0~rc2~dev6.2",
                        "4.1.0~rc2~dev6.3", "4.1.0~rc2~dev6.4", "4.1.0~rc2~dev6.4.1",
                        "4.1.0~rc2~dev6.4.2", "4.1.0~rc2~dev6.4.3", "4.1.0~rc2~dev6.4.4", guard.RELEASE):
            with self.subTest(version=version):
                self.enrolled = "active"
                with self.assertRaisesRegex(ValueError, GATE):
                    installer.inventory(MONITOR, version)
                self.enrolled = "inactive"
                link = self.root / GATE
                link.symlink_to("absent-template")
                with self.assertRaisesRegex(ValueError, GATE):
                    installer.inventory(MONITOR, version)
                link.unlink()
                self.loaded = OTHER + " loaded active running policy"
                with self.assertRaisesRegex(ValueError, "LSM"):
                    installer.inventory(MONITOR, version)
                self.loaded = ""
                installer.inventory(MONITOR, version)
        self.admin.assert_not_called()

    def test_system_gate_requires_shutdown_even_on_edition_change(self):
        self.loaded = guard.EXEC_GATE+" loaded active running policy"
        with self.assertRaisesRegex(ValueError, "execution gate"):
            installer.inventory(MONITOR, guard.RELEASE)
        self.loaded = guard.EXEC_GATE+" loaded inactive dead policy"
        installer.inventory(MONITOR, guard.RELEASE)
        self.enabled = guard.EXEC_GATE+" enabled"
        with self.assertRaisesRegex(ValueError, "execution gate"):
            installer.inventory(MONITOR, guard.RELEASE)
        self.admin.assert_not_called()

    def test_unknown_and_transitional_states_are_not_treated_as_stopped(self):
        for state in ("enabled", "enabled-runtime"):
            self.enabled = OTHER + " " + state
            with self.assertRaises(ValueError):
                installer.check_gates_stopped()
        self.enabled = ""
        for active in ("activating start", "deactivating stop", "reloading reload",
                       "active running", "inactive auto-restart", "unreadable"):
            self.loaded = OTHER + " loaded " + active
            with self.assertRaises(ValueError):
                installer.check_gates_stopped()
        self.loaded = OTHER + " loaded failed failed policy\n" + GATE + " loaded inactive dead policy"
        installer.check_gates_stopped()
        self.service.side_effect = subprocess.CalledProcessError(1, ["systemctl"])
        with self.assertRaises(subprocess.CalledProcessError):
            installer.check_gates_stopped()

    def test_late_activation_blocks_dpkg_but_cleans_staging(self):
        installer.inventory(MONITOR, guard.RELEASE)
        folder = "/run/hearthav-install.1234567890"
        def stage(program, *args, **kwargs):
            if program == "mktemp":
                return folder
            if program == "sha256sum":
                self.loaded = OTHER + " loaded active running policy"
                return guard.sha(b"test") + "  " + folder + "/hearthav.deb"
        self.admin.side_effect = stage
        with self.assertRaisesRegex(ValueError, "LSM"):
            installer.staged_install(b"test")
        self.assertEqual([call.args[0] for call in self.admin.call_args_list],
                         ["mktemp", "tee", "sha256sum", "unlink", "rmdir"])

    def test_active_gate_blocks_removal_before_stopping_services(self):
        self.loaded = OTHER + " loaded active running policy"
        with self.assertRaisesRegex(ValueError, "LSM"):
            installer.remove(MONITOR, self.root)
        self.admin.assert_not_called()
        self.session.assert_not_called()

    def test_fresh_standard_install_refuses_leftover_template(self):
        with patch.object(os.path, "lexists", side_effect=lambda name: name == "/" + TEMPLATE):
            with self.assertRaisesRegex(ValueError, "installation path already exists"):
                installer.inventory(MONITOR, None)
        self.admin.assert_not_called()


if __name__ == "__main__":
    unittest.main()
