# SPDX-License-Identifier: GPL-2.0-only
"""Offline upgrade, rollback, setup choices and coverage checks."""
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch
import json
import os
import tempfile
import unittest

import core_alerts
import guard
import setup_core as core
import setup_desktop as setup

PACKAGE_INDEX = b"ownership-v1 dpkg\n1 2 3 4 /usr/bin/example\n"


@contextmanager
def installation(legacy=False):
    # Model a complete, root-owned hierarchy without touching system paths.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        binary, config, system = [root/name for name in ("bin", "config", "system")]
        for directory in (binary, config, system):
            directory.mkdir(mode=0o755)
        programs = tuple(binary/path.name for path in core.PROGRAMS)
        files = (*programs, system/core.SERVICE, system/"hearth-recovery.service", system/core.GATE, system/"users")
        settings = tuple(config/path.name for path in core.SETTINGS)
        receipt = config/"desktop.json"
        new = {p: ("test "+p.name).encode() for p in files}
        pins = tuple((len(value), core.digest(value)) for value in new.values())
        lstat = Path.lstat
        fstat = os.fstat

        def owned(info):
            return SimpleNamespace(st_mode=info.st_mode & ~0o022, st_nlink=info.st_nlink,
                                   st_size=info.st_size, st_uid=0)

        user = SimpleNamespace(pw_uid=1000, pw_name="alex", pw_dir="/home/alex")
        with patch.multiple(core, BIN=binary, CONFIG=config, SYSTEM=system, RECEIPT=receipt, PROGRAMS=programs,
                            FILES=files, SETTINGS=settings, USERS=files[-1], STATE=root/"state", PINS=pins), \
                patch.object(Path, "lstat", lambda path: owned(lstat(path))), \
                patch.object(core.os, "fstat", lambda fd: owned(fstat(fd))), \
                patch.object(core.pwd, "getpwuid", return_value=user), \
                patch.object(core.pwd, "getpwnam", side_effect=KeyError), \
                patch.object(core, "build_package_index", return_value=PACKAGE_INDEX), \
                patch.object(core, "command"), patch.object(core, "firewall_handle", return_value=None), \
                patch.object(core.sys, "stdin", SimpleNamespace(buffer=BytesIO(b"".join(new.values())))), \
                patch.object(core, "system", return_value=Mock(returncode=0)) as systemctl:
            previous = {p: ("old "+p.name).encode() for p in (*files, *settings)
                        if not legacy or p not in (system/core.GATE, config/"wall", config/"gate")}
            if not legacy:
                previous.update(core.defense_settings(1000, "shadow", "enforce"))
            previous[receipt] = core.receipt(previous, 1000, tuple(previous))
            for p, value in previous.items():
                p.write_bytes(value)
            yield previous, systemctl


class Upgrade(unittest.TestCase):
    def test_wall_preview_reads_kernel_without_assuming_unreadable_means_off(self):
        for config, modes, warn in ((["landlock,bpf", FileNotFoundError()], core.WALL_MODES, False),
                                    (["landlock,apparmor"], ("off",), True),
                                    (["landlock,bpf", "1"], ("off", "shadow"), True),
                                    ([PermissionError(), FileNotFoundError()], core.WALL_MODES, True)):
            with self.subTest(config=config), patch.object(Path, "read_text", side_effect=config):
                allowed, note = setup.wall_options()
                self.assertEqual(allowed, modes)
                self.assertEqual(bool(note), warn)

    def test_installation_pins_both_accounts_the_unit_and_per_account_policy(self):
        self.assertEqual(core.FILES[-1], core.USERS)
        self.assertIn(core.SYSTEM/core.GATE, core.FILES)
        self.assertIn(guard.GATE_UNIT, guard.UNIFIED_FILES)
        system = Path(__file__).resolve().parent/"core/system"
        config = (system/"hearthd.conf").read_text()
        self.assertEqual(config.count("u hearth-gate "), 1)
        self.assertIn("User=hearth-gate\n", (system/core.GATE).read_text())
        self.assertIn("ConditionFileNotEmpty=/etc/hearthd/gate", (system/core.GATE).read_text())
        self.assertIn(core.GATE, (system/core.SERVICE).read_text())

    def test_legacy_upgrade_uses_complete_previous_inventory_and_enables_selected_checks(self):
        with installation(legacy=True) as (old, ctl):
            self.assertEqual(core.inventory(1000), old)
            self.assertEqual(core.defense_modes(1000), ("off", "off"))
            with patch.object(Path, "read_text", return_value="landlock,bpf"):
                core.change("install", 1000, "shadow", "enforce")
            self.assertEqual(core.defense_modes(1000), ("shadow", "enforce"))
            current = core.inventory(1000)
            self.assertEqual(current[core.CONFIG/"gate"], b"1000 enforce /home/alex/Downloads\n")
            self.assertIn(call("start", core.GATE), ctl.call_args_list)
            self.assertEqual(set(current), {*old, core.SYSTEM/core.GATE, core.CONFIG/"gate",
                                            core.CONFIG/"wall", core.package_index_path()})
            self.assertEqual(current[core.package_index_path()], PACKAGE_INDEX)
            (core.CONFIG/"wall").write_bytes(b"autonomous\n")
            with self.assertRaisesRegex(ValueError, "changed"):
                core.inventory(1000)

    def test_upgrade_never_claims_a_new_component_owned_by_someone_else(self):
        with installation(legacy=True):
            for path in (core.SYSTEM/core.GATE, core.CONFIG/"gate", core.CONFIG/"wall"):
                path.write_bytes(b"existing")
                with self.assertRaises(ValueError):
                    core.inventory(1000)
                self.assertEqual(path.read_bytes(), b"existing")
                path.unlink()

    def test_activation_error_restores_baseline_without_new_files(self):
        with installation(legacy=True) as (old, ctl):
            def fail_gate(*args, **kw):
                if args == ("start", core.GATE):
                    raise OSError("unavailable scanner")
                return Mock(returncode=0)
            ctl.side_effect = fail_gate
            with patch.object(Path, "read_text", return_value="landlock,bpf"), self.assertRaisesRegex(
                    OSError, "unavailable scanner"):
                core.change("install", 1000, "shadow", "enforce")
            self.assertEqual(core.inventory(1000), old)
            self.assertFalse((core.SYSTEM/core.GATE).exists())
            self.assertFalse(core.package_index_path().exists())
            self.assertEqual(core.defense_modes(1000), ("off", "off"))

    def test_off_and_removal_do_not_leave_marks_configured(self):
        with installation() as (old, ctl):
            self.assertEqual(core.inventory(1000), old)
            with patch.object(Path, "read_text", return_value="landlock,bpf"):
                core.change("install", 1000)
            self.assertEqual((core.CONFIG/"gate").read_bytes(), b"")
            self.assertEqual(core.defense_modes(1000), ("off", "off"))
            self.assertNotIn(call("start", core.GATE), ctl.call_args_list)
            core.change("remove", 1000)
            self.assertIn(call("stop", core.GATE), ctl.call_args_list)
            self.assertFalse(any(p.exists() for p in old))

    def test_disputed_table_keeps_the_core_and_receipt_during_removal(self):
        with installation() as (old, ctl), patch.object(
                core, "firewall_handle", side_effect=ValueError("foreign table")) as verify:
            with self.assertRaisesRegex(ValueError, "foreign table"):
                core.change("remove", 1000)
            verify.assert_called_once_with(old)
            self.assertEqual(core.inventory(1000), old)
            self.assertNotIn("delete", [arg for request in core.command.call_args_list for arg in request.args])
            self.assertIn(call("start", core.SERVICE), ctl.call_args_list)
            self.assertIn(call("start", core.GATE), ctl.call_args_list)

    def test_invalid_or_unavailable_mode_never_stops_a_working_install(self):
        for wall, gate in (("strict", "off"), ("shadow", "allow"), ("shadow", "off")):
            with installation() as (old, ctl):
                with patch.object(Path, "read_text", return_value="landlock"), self.assertRaises(ValueError):
                    core.change("install", 1000, wall, gate)
                self.assertEqual(core.inventory(1000), old)
                ctl.assert_not_called()
        with self.assertRaises(ValueError):
            core.defense_settings(0, "off", "enforce")

    def test_protection_choice_survives_update_and_reports_effective_mode(self):
        with installation(), patch.object(os, "getuid", return_value=1000), \
                patch.object(setup, "unit_path", return_value=Path("/test/absent-unit")), \
                patch.object(setup, "desktop_path", return_value=Path("/test/absent-icon")):
            opts = setup.current_options(True)
            self.assertEqual(opts, setup.Options(True, False, False, "shadow", "enforce"))
        state = dict(mode="lsm", partial=False, control=True,
                     wall=dict(configured=True, active=True, healthy=True, mode="shadow"),
                     gate=dict(configured=True, active=True, healthy=True, mode="enforce"))
        with patch.object(core_alerts, "current_status", return_value=state):
            message, warning = setup.completion(opts)
            self.assertFalse(warning)
            self.assertIn("HearthGate", message)
            opts.wall = "autonomous"
            message, warning = setup.completion(opts)
            self.assertTrue(warning)
            self.assertIn("observing only", message)
            state["gate"]["healthy"] = False
            self.assertIn("HearthGate could not confirm", setup.completion(opts)[0])

    @patch.object(core.subprocess, "check_output")
    def test_removal_uses_only_receipted_client_and_exact_verified_handle(self, check):
        previous = {core.SYSTEM/core.GATE: b"unit", Path("/usr/bin/hearth-ctl"): b"client"}
        check.return_value = b"17\n"
        self.assertEqual(core.firewall_handle(previous), "17")
        check.assert_called_once_with(["/usr/bin/hearth-ctl", "firewall-handle"], timeout=10)
        check.return_value = b"absent\n"
        self.assertIsNone(core.firewall_handle(previous))
        for reply in (b"", b"0\n", b"-1\n", b"01\n", b"2", b"3\n4\n", b"18446744073709551616\n"):
            check.return_value = reply
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                core.firewall_handle(previous)
        check.reset_mock()
        with self.assertRaises(ValueError):
            core.firewall_handle({core.SYSTEM/core.GATE: b"unit"})
        check.assert_not_called()
        check.return_value = b'{"nftables":[{"table":{"name":"avfw","family":"inet","handle":2}}]}'
        with self.assertRaises(ValueError):
            core.firewall_handle({Path("/usr/bin/hearth-ctl"): b"legacy"})
        check.assert_called_once_with(["/usr/sbin/nft", "-j", "-a", "list", "tables"], timeout=10)

    def test_missing_companion_rejected_for_a_current_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/guard.CORE_MANIFEST
            path.parent.mkdir(parents=True)
            path.write_text("".join(f"{'a'*64}  {name}\n" for name in sorted(guard.UNIFIED_FILES-{guard.GATE_UNIT})))
            path.chmod(0o644)
            self.assertIn("manifest_invalid", json.dumps(guard.verify_core(root, os.getuid())["failures"]))


if __name__ == "__main__":
    unittest.main()
