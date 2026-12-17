#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Independent core inventory and simulated manager replies. No live unit calls."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard


class CoreGuard(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.wants = self.root/"wants"
        self.wants.mkdir()
        self.uid = os.getuid()

    def stage(self):
        lines = []
        for relative in sorted(guard.CORE_FILES):
            path = self.root/relative
            path.parent.mkdir(parents=True, exist_ok=True)
            data = relative.encode("ascii")
            path.write_bytes(data)
            path.chmod(0o755 if relative in guard.CORE_COMMANDS else 0o644)
            lines.append(f"{guard.sha(data)}  {relative}\n")
        manifest = self.root/guard.CORE_MANIFEST
        manifest.write_text("".join(lines))
        manifest.chmod(0o644)
        return manifest

    def check(self):
        return guard.verify_core(self.root, self.uid)

    def test_optional_and_complete_inventory(self):
        self.assertEqual(self.check(), {"manifest": None, "failures": []})
        manifest = self.stage()
        self.assertEqual(self.check(), {"manifest": guard.sha(manifest.read_bytes()), "failures": []})
        (self.root/guard.CORE_LIB/"other.py").touch()
        self.assertEqual(self.check()["failures"][0]["cause"], "unexpected_entries")

    def test_missing_changed_symlink_and_metadata(self):
        self.stage()
        (self.root/guard.CORE_LIB/"core.py").write_bytes(b"changed")
        (self.root/"usr/bin/hearth-sandbox").chmod(0o777)
        (self.root/"usr/lib/systemd/system/hearthav-protect@.service").unlink()
        gate = self.root/guard.CORE_LIB/"hearth-gate"
        gate.unlink()
        gate.symlink_to("hearth-sensor")
        self.assertCountEqual([e["cause"] for e in self.check()["failures"]],
                              ["content", "missing", "metadata_or_access", "metadata_or_access"])

    def test_never_expand_inventory_from_disk(self):
        manifest = self.stage()
        original = manifest.read_text()
        for bad in (original*2, original.replace("core.py", "../core.py"), "", "wrong"):
            manifest.write_text(bad)
            self.assertEqual(self.check()["failures"][0]["cause"], "manifest_invalid")
        manifest.unlink()
        self.assertTrue(self.check()["failures"])

    def test_only_documented_grant_override(self):
        unit = "hearthav-protect@1000.service"
        relative = f"etc/systemd/system/{unit}.d/test.conf"
        path = self.root/relative
        path.parent.mkdir(parents=True)
        normal = ("[Service]\nExecStart=\nExecStart=/usr/lib/hearthav-core/hearth-gate --core %i "
                  "--ssh /usr/bin/ssh\n")
        path.write_text(normal)
        path.chmod(0o644)
        self.assertTrue(guard.grant_override(unit, "/"+relative, self.root, self.uid))
        for bad in (normal+"User=root\n", normal.replace("%i", "1001"), normal.replace("--ssh", "--bad"),
                    normal.replace("/usr/bin/ssh", "../ssh"), normal.replace("hearth-gate", "other")):
            path.write_text(bad)
            self.assertFalse(guard.grant_override(unit, "/"+relative, self.root, self.uid))

    def test_enabled_and_manual_instances(self):
        sensor = "hearthav-sensor@1000.service"
        (self.wants/"hearthav-monitor@alice.service").touch()
        (self.wants/sensor).touch()
        (self.root/"hearthav-protect-1000").mkdir()
        altered = {}
        def show(args, **kwargs):
            unit = args[-1]
            props = dict(ActiveState="active", SubState="running", UnitFileState="enabled",
                         Type="notify", NotifyAccess="main", WatchdogUSec="6s", DynamicUser="yes",
                         FragmentPath="/lib/systemd/system/"+unit.replace("@1000", "@").replace("@alice", "@"))
            if unit == sensor:
                props.update(User="hearth-sensor-1000", NotifyAccess="all",
                             StatusText="Kernel event stream connected")
                props.update(altered)
            if unit == "hearthav-protect@1000.service":
                props.update(User="hearth-guard-1000", UnitFileState="disabled",
                             StatusText="Core file and executable mapping policy active")
            return SimpleNamespace(stdout="\n".join(f"{k}={v}" for k,v in props.items()))
        with patch.object(guard, "WANTS", self.wants), patch.object(subprocess, "run", side_effect=show) as run:
            self.assertEqual(guard.units(runtime=self.root), [])
            self.assertIn("hearthav-protect@1000.service", [c.args[0][-1] for c in run.call_args_list])
            for altered, expected in ((dict(DynamicUser="no"), "sensor_identity"),
                                      (dict(ActiveState="failed"), "sensor_inactive"),
                                      (dict(StatusText=""), "sensor_unconfirmed"),
                                      (dict(NotifyAccess="main"), "sensor_watchdog_disabled"),
                                      (dict(DropInPaths="/tmp/unsafe"), "sensor_override")):
                self.assertEqual(guard.units(runtime=self.root), [expected])
            altered = {}
            (self.wants/"hearthav-protect@0.service").touch()
            self.assertEqual(guard.units(runtime=self.root), ["protect_orphan"])


if __name__ == "__main__":
    unittest.main()
