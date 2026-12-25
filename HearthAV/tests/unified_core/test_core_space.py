# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the privileged installer's normal file operations in a private directory.

No real account, admin action or system unit. Inject only synthetic storage failures.
"""
from contextlib import contextmanager
import errno
import io
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, call, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import setup_core as core
import setup_desktop as setup


@contextmanager
def fixture(upgrade, *, package_index=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        binary, config, units = root / "bin", root / "config", root / "units"
        units.mkdir()
        programs = (binary / "engine", binary / "client", binary / "helper", units / "ctl")
        payload = (*programs, units / "first", units / "second", units / "account")
        settings = (config / "kernel", config / "enroll", config / "firewall")
        receipt = config / "desktop.json"
        file_data = {p: ("build " + p.name).encode() for p in payload}
        pins = [(len(b), core.digest(b)) for b in file_data.values()]
        stdin = SimpleNamespace(buffer=io.BytesIO(b"".join(file_data.values())))
        original = {}
        if upgrade:
            binary.mkdir()
            config.mkdir()
            for p in (*payload, *settings, receipt):
                original[p] = ("earlier " + p.name).encode()
                p.write_bytes(original[p])
                p.chmod(0o755 if p in programs else 0o644)
        absent = {Path("/run/hearthd"), Path("/usr/lib/hearthav")}
        lexists = os.path.lexists

        def exists(path):
            if Path(path) in absent or not Path(path).is_relative_to(root):
                return False
            return lexists(path)

        with patch.multiple(core, BIN=binary, CONFIG=config, PROGRAMS=programs, FILES=payload,
                            SETTINGS=settings, RECEIPT=receipt, PINS=pins, USERS=payload[-1], STATE=root/"state"), \
                patch.object(core.sys, "stdin", stdin), patch.object(core, "command"), \
                patch.object(core, "inventory", return_value=original), \
                patch.object(core, "build_package_index", return_value=package_index), \
                patch.object(core, "system", return_value=Mock(returncode=0)) as system, \
                patch.object(core, "desktop_account", return_value=True), \
                patch.object(core, "firewall_handle", return_value=None), \
                patch.object(core.pwd, "getpwnam", side_effect=KeyError), \
                patch.object(core.os.path, "lexists", side_effect=exists), \
                patch.object(Path, "read_text", return_value="landlock,bpf"):
            yield root, original, system, file_data


def files_at(root):
    return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


class GuidedCoreSpace(unittest.TestCase):
    def test_every_failed_staging_write_keeps_the_earlier_installation_running(self):
        native = tempfile.NamedTemporaryFile
        index = b"ownership-v1 dpkg\n1 2 3 4 /usr/bin/example\n"
        for upgrade, data in ((False, None), (True, None), (False, index), (True, index)):
            # Seven payloads, three settings and a receipt per generation.
            staged = (22 if upgrade else 11) + int(data is not None)
            for n in range(1, staged + 1):
                writes = 0

                def factory(**kwargs):
                    nonlocal writes
                    writes += 1
                    stream = native(**kwargs)
                    save = stream.write

                    def full(data):
                        save(data[:2])
                        raise OSError(errno.ENOSPC, "No space")

                    if writes >= n:
                        stream.write = full
                    return stream

                with self.subTest(upgrade=upgrade, indexed=data is not None, ordinal=n), \
                        fixture(upgrade, package_index=data) as (root, old, system, files):
                    with patch.object(core.tempfile, "NamedTemporaryFile", side_effect=factory), \
                            self.assertRaises(OSError) as failure:
                        core.change("install", 1000)
                    self.assertEqual(failure.exception.errno, errno.ENOSPC)
                    self.assertEqual(files_at(root), old)
                    self.assertEqual(core.BIN.exists(), upgrade)
                    self.assertEqual(core.CONFIG.exists(), upgrade)
                    self.assertNotIn(call("disable", "--now", core.SERVICE), system.call_args_list)
                    self.assertNotIn(call("start", core.SERVICE), system.call_args_list)
                    core.sys.stdin.buffer.seek(0)
                    core.change("install", 1000)
                    expected = {*files, *core.SETTINGS, core.RECEIPT}
                    if data is not None:
                        expected.add(core.package_index_path())
                        self.assertEqual(core.package_index_path().read_bytes(), data)
                    self.assertEqual(set(files_at(root)), expected)
                    self.assertTrue(all(p.read_bytes() == data for p, data in files.items()))
                    self.assertEqual(core.RECEIPT.read_bytes(), core.receipt(files_at(root), 1000))

    def test_late_allocation_error_happens_before_stopping_the_service(self):
        with fixture(True) as (root, old, system, _), patch.object(
                core.os, "fsync", side_effect=OSError(errno.EDQUOT, "Quota")):
            with self.assertRaises(OSError) as error:
                core.change("install", 1000)
            self.assertEqual(error.exception.errno, errno.EDQUOT)
            self.assertEqual(files_at(root), old)
            self.assertNotIn(call("disable", "--now", core.SERVICE), system.call_args_list)

    def test_late_replace_error_can_restore_without_another_file_allocation(self):
        native, replace = tempfile.NamedTemporaryFile, os.replace
        for n in range(1, 12):
            replacements = 0
            full = False

            def file(**kwargs):
                if full:
                    raise OSError(errno.ENOSPC, "No further allocations")
                return native(**kwargs)

            def move(source, dest):
                nonlocal full, replacements
                replacements += 1
                if replacements == n:
                    full = True
                    raise OSError(errno.ENOSPC, "Directory full")
                return replace(source, dest)

            with self.subTest(ordinal=n), fixture(True) as (root, old, system, _), \
                    patch.object(core.tempfile, "NamedTemporaryFile", side_effect=file), \
                    patch.object(core.os, "replace", side_effect=move):
                with self.assertRaisesRegex(OSError, "Directory full"):
                    core.change("install", 1000)
                self.assertEqual(files_at(root), old)
                self.assertIn(call("start", core.SERVICE), system.call_args_list)

    def test_fresh_replace_failure_cleans_staging_before_removing_folders(self):
        replace = os.replace
        for n in range(1, 12):
            index = 0

            def move(source, dest):
                nonlocal index
                index += 1
                if index == n:
                    raise OSError(errno.ENOSPC, "Full at rename")
                return replace(source, dest)

            with self.subTest(ordinal=n), fixture(False) as (root, old, system, _), \
                    patch.object(core.os, "replace", side_effect=move):
                with self.assertRaisesRegex(OSError, "Full at rename"):
                    core.change("install", 1000)
                self.assertEqual(files_at(root), old)
                self.assertFalse(core.BIN.exists() or core.CONFIG.exists())
                self.assertIn(call("daemon-reload"), system.call_args_list)

    def test_fresh_cleanup_preserves_independent_entries_and_the_underlying_error(self):
        replace = os.replace
        for failure in ("stage", "publish"):
            with self.subTest(failure=failure), fixture(False) as (root, _, system, _):
                separate = core.CONFIG / "separate"
                unused = core.USERS

                def interrupt(*_):
                    separate.write_bytes(b"keep")
                    unused.write_bytes(b"also keep")
                    raise OSError(errno.EDQUOT, "Quota reached")

                def move(source, dest):
                    if dest == core.PROGRAMS[1]:
                        interrupt()
                    return replace(source, dest)

                error = patch.object(core.os, "fsync", side_effect=interrupt) if failure == "stage" else (
                    patch.object(core.os, "replace", side_effect=move))
                with error, self.assertRaisesRegex(OSError, "Quota reached"):
                    core.change("install", 1000)
                self.assertEqual(files_at(root), {separate: b"keep", unused: b"also keep"})
                self.assertFalse(core.BIN.exists())
                if failure == "stage":
                    system.assert_not_called()
                else:
                    self.assertIn(call("daemon-reload"), system.call_args_list)

    def test_failed_start_uses_already_staged_rollback_and_preserves_service_state(self):
        native = tempfile.NamedTemporaryFile
        for enabled in (True, False):
            for active in (True, False):
                starts = 0

                def allocate(**kwargs):
                    if starts:
                        raise OSError(errno.ENOSPC, "No further allocations")
                    return native(**kwargs)

                def service(action, *args, **kwargs):
                    nonlocal starts
                    if action == "start":
                        starts += 1
                        if starts == 1:
                            raise OSError(errno.ENOSPC, "Start failed")
                    return Mock(returncode=int(not {"is-enabled": enabled, "is-active": active}.get(action, True)))

                with self.subTest(enabled=enabled, active=active), fixture(True) as (root, old, system, _), \
                        patch.object(core.tempfile, "NamedTemporaryFile", side_effect=allocate):
                    system.side_effect = service
                    with self.assertRaisesRegex(OSError, "Start failed"):
                        core.change("install", 1000)
                    self.assertEqual(files_at(root), old)
                    self.assertEqual(starts, 1 + active)
                    self.assertEqual(system.call_args_list.count(call("enable", core.SERVICE)), 1 + enabled)
                    for path in old:
                        self.assertEqual(path.stat().st_mode & 0o777, 0o755 if path in core.PROGRAMS else 0o644)

    def test_short_or_incorrect_staging_output_never_publishes(self):
        native = tempfile.NamedTemporaryFile
        for truncated in (True, False):
            def factory(**kwargs):
                stream = native(**kwargs)
                write = stream.write
                stream.write = lambda data: write(data[:-1] if truncated else b"!" * len(data))
                return stream

            with self.subTest(truncated=truncated), fixture(True) as (root, old, system, _), \
                    patch.object(core.tempfile, "NamedTemporaryFile", side_effect=factory):
                with self.assertRaises(OSError) as failure:
                    core.change("install", 1000)
                self.assertEqual(failure.exception.errno, errno.EIO)
                self.assertEqual(files_at(root), old)
                system.assert_not_called()

    def test_storage_message_is_distinct_from_declined_authorization(self):
        for gui in (False, True):
            for enable in (False, True):
                for code, phrase in ((73, "space"), (1, "approval"), (126, "approval"), (127, "approval")):
                    with self.subTest(gui=gui, enable=enable, code=code), patch.object(
                            setup, "PAYLOAD", Path(os.devnull)), patch.object(
                            setup.subprocess, "run", return_value=Mock(returncode=code)), \
                            self.assertRaisesRegex(ValueError, phrase):
                        setup.admin_core(Mock(ui=gui), enable)

    def test_package_and_scheduler_failures_describe_the_right_recovery_step(self):
        for gui in (False, True):
            for tool in ("/usr/bin/dnf", "/usr/bin/apt-get", setup.SYSTEMCTL):
                package = tool != setup.SYSTEMCTL
                commands = [[tool, "install" if package else "start", "clamav-freshclam"]]
                with self.subTest(gui=gui, tool=tool):
                    with patch.object(
                            setup, "update_plan", return_value=commands) as plan, patch.object(
                            setup.subprocess, "run", side_effect=OSError(errno.EIO, "Interrupted")) as run, \
                            self.assertRaises(ValueError) as failure:
                        setup.prepare_native(Mock(ui=gui), commands)
                    message = str(failure.exception)
                    self.assertIn("approval", message)
                    if package:
                        self.assertIn("software manager", message)
                        self.assertIn("space", message)
                        plan.assert_not_called()
                    else:
                        self.assertIn("FreshClam", message)
                        self.assertNotIn("connection", message)
                        plan.assert_called_once_with()
                    self.assertEqual(run.call_count, 1)
                    self.assertEqual(run.call_args.args[0][-3:], commands[0])


if __name__ == "__main__":
    unittest.main()
