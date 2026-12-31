#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Disposable package tree and simulated systemd replies. No service or privilege changes."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import installer
import package

MONITOR = "hearthav-monitor@alice.service"
INPUT = "hearthav-input@alice.service"
SHIELD = "hearthav-shield@alice.service"
LSM = "hearthav-lsm@alice.service"


class MountGateUnits(unittest.TestCase):
    def test_manager_descriptor_and_matching_helpers(self):
        for path, command in (
            ("system/hearthav-input@.service", "hearth-shield --inputs %i"),
            ("confinement/exec-gate/hearthav-exec-gate.service", "hearth-exec-gate"),
        ):
            with self.subTest(unit=path):
                lines = (_ROOT / path).read_text(encoding="utf-8").splitlines()
                for key, value in (("StandardInput", "file:/"), ("ProtectSystem", "strict"),
                                   ("NoNewPrivileges", "yes"), ("Type", "notify"),
                                   ("ExecStart", "/usr/lib/hearthav/" + command + " --manager-root")):
                    self.assertEqual([line for line in lines if line.startswith(key + "=")], [key + "=" + value])
                self.assertFalse(any(line.startswith(("ReadWritePaths=", "BindPaths=")) for line in lines))


def properties(name, changes=None):
    props = dict(LoadState="loaded", ActiveState="active", SubState="running",
                 UnitFileState="enabled", NeedDaemonReload="no", Type="notify",
                 User="hearthav-shield", Group="hearthav-shield",
                 NotifyAccess="main", WatchdogUSec="6s", StatusText="monitor only",
                 FragmentPath="/usr/lib/systemd/system/" + name.replace("@alice", "@"))
    props.update(changes or {})
    return "\n".join(f"{key}={value}" for key, value in props.items())


class InputService(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.mock(guard, "WANTS", new=self.root)
        self.mock(subprocess, "run", side_effect=AssertionError("Unexpected subprocess"))
        (self.root / MONITOR).touch()

    def mock(self, obj, name, **options):
        swap = patch.object(obj, name, **options)
        self.addCleanup(swap.stop)
        return swap.start()

    def query(self, changes=None):
        calls = []
        observations = {}

        def show(args, **kwargs):
            name = args[-1]
            calls.append(name)
            self.assertIn("show", args)
            self.assertIn("WatchdogUSec", args[-2])
            self.assertIn("Group", args[-2])
            return SimpleNamespace(stdout=properties(name, changes if name == INPUT else None))

        with patch.object(subprocess, "run", side_effect=show):
            issues = guard.units(observations)
        self.assertEqual(observations, {MONITOR: "monitor only"})
        return issues, calls

    def test_interpreter_status_is_bounded_and_advisory(self):
        props = dict(ActiveState="active", Type="notify", User="hearthav-shield", Group="hearthav-shield",
                     NotifyAccess="main", WatchdogUSec="6s")
        for line, state in [("denied=3 unknown=0 overflow=0", "active"),
                            ("denied=0 unknown=1 overflow=0", "degraded"),
                            ("denied=0 unknown=0 overflow=1", "degraded"),
                            ("denied=-1 unknown=0 overflow=0", "unconfirmed"),
                            ("arbitrary text", "unconfirmed")]:
            props["StatusText"] = "Interpreter gate " + line
            self.assertEqual(guard.input_status(props)["state"], state)
            self.assertEqual(guard.input_status(props | {"ActiveState": "failed"})["state"], "unconfirmed")

    def test_system_gate_needs_a_verified_effective_unit_and_valid_counters(self):
        (self.root / guard.EXEC_GATE).touch()
        active = "denied=5 allowed=23 unknown=0 overflow=0"
        for changes, expected, issue in (({}, "active", None),
                ({"StatusText": active.replace("unknown=0", "unknown=1")}, "degraded", None),
                ({"StatusText": "denied=1"}, "unconfirmed", "exec_gate_unconfirmed"),
                ({"ActiveState": "failed"}, "unconfirmed", "exec_gate_inactive"),
                ({"User": "root"}, "unconfirmed", "exec_gate_identity"),
                ({"DropInPaths": "/tmp/other"}, "unconfirmed", "exec_gate_override")):
            def show(args, **kwargs):
                values = {"StatusText": active} | changes if args[-1] == guard.EXEC_GATE else {}
                return SimpleNamespace(stdout=properties(args[-1], values))
            state = {}
            with patch.object(subprocess, "run", side_effect=show), patch.object(guard, "SYSTEM", True):
                issues = guard.units(execution=state)
            self.assertEqual(issues, [issue] if issue else [])
            self.assertEqual(state["state"], expected)

    def test_lsm_requires_an_active_attributed_readiness_report(self):
        (self.root / LSM).touch()
        active = {"StatusText": "Downloads exec and interpreter hooks active"}
        for changes, problem in ((active, None), ({"StatusText": "Interpreter changed"}, "lsm_unconfirmed"),
                                 (active | {"ActiveState": "activating"}, "lsm_unconfirmed"),
                                 (active | {"User": "root"}, "lsm_identity"),
                                 (active | {"DropInPaths": "/etc/other"}, "lsm_override")):
            def show(args, **kwargs):
                return SimpleNamespace(stdout=properties(args[-1], changes if args[-1] == LSM else None))
            state = {}
            with patch.object(subprocess, "run", side_effect=show), patch.object(guard, "OPTIONAL", ("lsm",)):
                issues = guard.units(lsm=state)
            self.assertEqual(issues, [problem] if problem else [])
            self.assertEqual(state["state"], "unconfirmed" if problem else "active")

    def test_inventory_contains_both_protected_files(self):
        root = self.root / "package"
        package.stage(root)
        unit = root / "usr/lib/systemd/system/hearthav-input@.service"
        script = root / guard.LIB / "script_guest.py"
        lines = unit.read_text().splitlines()
        for line in ("User=hearthav-shield", "Group=hearthav-shield", "Type=notify",
                     "NotifyAccess=main", "WantedBy=multi-user.target"):
            self.assertIn(line, lines)
        self.assertTrue(any(line.startswith("WatchdogSec=") for line in lines))
        self.assertFalse(any("hearthav-input@" in key for key in guard.LINKS))
        for path in (unit, script):
            before = path.read_bytes()
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            path.write_bytes(before + b"\n")
            result = guard.verify(root, os.getuid())
            self.assertFalse(result["ok"])
            self.assertEqual(result["failures"][0]["path"], str(path.relative_to(root)))
            path.write_bytes(before)

    def test_guard_checks_enabled_instances_only(self):
        issues, calls = self.query()
        self.assertEqual(issues, [])
        self.assertNotIn(INPUT, calls)
        self.assertNotIn(SHIELD, calls)
        for name in (INPUT, SHIELD):
            (self.root / name).touch()
        issues, calls = self.query()
        self.assertEqual(issues, [])
        self.assertEqual(calls.count(INPUT), 1)
        self.assertEqual(calls.count(SHIELD), 1)

    def test_effective_service_requirements(self):
        (self.root / INPUT).touch()
        cases = [
            ({"ActiveState": "failed"}, "input_inactive"),
            ({"ActiveState": "activating", "SubState": "auto-restart"}, "input_inactive"),
            ({"UnitFileState": "disabled"}, "input_not_enabled"),
            ({"FragmentPath": "/tmp/other.service"}, "input_override"),
            ({"DropInPaths": "/etc/override"}, "input_override"),
            ({"NeedDaemonReload": "yes"}, "input_override"),
            ({"NotifyAccess": "all"}, "input_watchdog_disabled"),
            ({"Type": "simple"}, "input_watchdog_disabled"),
            ({"WatchdogUSec": "0"}, "input_watchdog_disabled"),
            ({"WatchdogUSec": "infinity"}, "input_watchdog_disabled"),
            ({"User": "root"}, "input_identity"),
            ({"Group": "root"}, "input_identity"),
        ]
        for changes, problem in cases:
            with self.subTest(changes=changes):
                self.assertEqual(self.query(changes)[0], [problem])

    def test_orphan_instance_never_becomes_an_untrusted_query(self):
        other = "hearthav-input@other.service"
        (self.root / other).touch()
        issues, calls = self.query()
        self.assertEqual(issues, ["input_orphan"])
        self.assertNotIn(other, calls)

    def test_orderly_shutdown_retains_prior_failures(self):
        with patch.object(subprocess, "run", return_value=SimpleNamespace(stdout="stopping")):
            problems = ["input_inactive", "input_override"]
            self.assertEqual(guard.during_shutdown(problems, []), ["input_override"])
            self.assertEqual(guard.during_shutdown(problems, ["input_inactive"]), problems)

    def test_maintenance_refuses_activity_or_enablement(self):
        self.mock(installer, "check_prefixes")
        self.mock(installer, "guard_identity")
        self.mock(os.path, "lexists", return_value=False)
        def inactive(*args, **kw):
            return "inactive" if "is-active" in args else ""
        run = self.mock(installer, "run", side_effect=inactive)
        installer.inventory(MONITOR, guard.RELEASE)
        for unit in (INPUT, SHIELD, LSM, guard.EXEC_GATE):
            run.side_effect = lambda *args, **kw: "active" if args[-1] == unit else "inactive"
            with self.assertRaisesRegex(ValueError, unit):
                installer.inventory(MONITOR, guard.RELEASE)
            run.side_effect = inactive
            path = self.root / unit
            path.symlink_to("absent-template")
            with self.assertRaisesRegex(ValueError, unit):
                installer.inventory(MONITOR, guard.RELEASE)
            path.unlink()
        (self.root / "hearthav-input@other.service").touch()
        with self.assertRaisesRegex(ValueError, "Another boot scanner"):
            installer.inventory(MONITOR, guard.RELEASE)

    def test_installer_rejects_unexpected_effective_template(self):
        for changes in ({"LoadState": "masked"}, {"WatchdogUSec": "0"}, {"WatchdogUSec": "infinity"}, {"User": "root"},
                        {"DropInPaths": "/etc/override"}, {"Type": "simple"}):
            def show(*args):
                return properties(args[-1], changes if args[-1] == INPUT else None)
            with patch.object(installer, "run", side_effect=show), self.assertRaisesRegex(ValueError, INPUT):
                installer.check_units(MONITOR)

    def test_stopped_watchdog_requires_verified_disabled_template(self):
        stopped = dict(ActiveState="inactive", SubState="dead", UnitFileState="disabled", WatchdogUSec="infinity")
        path = "usr/lib/systemd/system/hearthav-input@.service"
        data = (package.ROOT / guard.SOURCES[path]).read_bytes()
        def show(*args):
            return properties(args[-1], stopped if args[-1] == INPUT else None)
        self.mock(installer, "run", side_effect=show)
        read = self.mock(guard, "read_file", return_value=data)
        installer.check_units(MONITOR, {path: data})
        read.assert_called_once_with(Path("/"+path), 65536, 0, 0o644)
        for changes in ({"UnitFileState": "enabled"}, {"ActiveState": "active"},
                        {"SubState": "auto-restart"}, {"NotifyAccess": "all"}, {"User": "root"}):
            with patch.dict(stopped, changes), self.assertRaisesRegex(ValueError, INPUT):
                installer.check_units(MONITOR, {path: data})
        read.return_value = b"[Service]\nWatchdogSec=0\n"
        for expected in (data, read.return_value):
            with self.assertRaisesRegex(ValueError, INPUT):
                installer.check_units(MONITOR, {path: expected})

    def test_installation_never_activates_either_optional_service(self):
        def systemctl(*args):
            if "show" in args:
                return properties(args[-1])
            return "enabled" if "is-enabled" in args else "active"

        def session(*args):
            if args[0] == "show":
                return "FragmentPath=/usr/lib/systemd/user/" + installer.RELAY
            return "active"

        admin = self.mock(installer, "admin")
        self.mock(installer, "run", side_effect=systemctl)
        self.mock(installer, "session", side_effect=session)
        for name in ("guard_identity", "receipt", "migrate"):
            self.mock(installer, name)
        self.mock(package, "files", return_value=({guard.MANIFEST: b"manifest"}, {}))
        self.mock(guard, "verify", return_value={"ok": True, "manifest": guard.sha(b"manifest")})
        self.mock(installer, "state_folder", return_value=self.root/".local/state/hearthav")
        installer.activate(MONITOR, SimpleNamespace(home=self.root))
        for command in admin.call_args_list:
            self.assertNotIn(INPUT, command.args)
            self.assertNotIn(SHIELD, command.args)
            self.assertNotIn(LSM, command.args)
        admin.assert_any_call("systemctl", "enable", installer.GUARD, MONITOR)


if __name__ == "__main__":
    unittest.main()
