# SPDX-License-Identifier: GPL-2.0-only
"""Read-only installer and portable observations with synthetic machine snapshots."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import installer
import portable
import setup_desktop as setup


class Preflight(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        self.files = {"/proc/self/status": "Name:\ttest\nSeccomp:\t2\n"}
        self.tools = {"/usr/bin/apt-get", "/usr/bin/sudo"}

        def read(path):
            if str(path) not in self.files:
                raise FileNotFoundError
            return self.files[str(path)]

        enter(patch.dict(sys.modules, {"gi": None, "sqlite3": SimpleNamespace(sqlite_version_info=(3, 35, 0))}))
        self.libc = enter(patch("ctypes.CDLL"))
        self.libc.return_value.syscall.return_value = 4
        self.machine = enter(patch.object(portable.platform, "machine", return_value="x86_64"))
        self.release = enter(patch.object(portable.platform, "release", return_value="5.15.0"))
        enter(patch.object(portable.platform, "freedesktop_os_release", return_value={"ID": "ubuntu"}))
        enter(patch.object(Path, "is_dir", return_value=True))
        enter(patch.object(Path, "is_file", new=lambda path: str(path) in self.tools))
        enter(patch.object(Path, "exists", return_value=False))
        enter(patch.object(Path, "read_text", new=read))
        enter(patch.object(os, "access", side_effect=lambda path, mode: str(path) in self.tools))
        enter(patch.object(os.path, "lexists", return_value=False))
        enter(patch.object(setup.guard, "managed_generation", return_value=None))
        self.which = enter(patch.object(portable.shutil, "which", return_value=None))
        self.run = enter(patch.object(subprocess, "run", side_effect=AssertionError("Unexpected process")))

    def test_kernel_label_does_not_substitute_for_running_abi(self):
        for label, abi in (("5.15.0", 4), ("6.8.0", 3), ("6.8.0", 1), ("7.0", 2), ("6.8.0", -1)):
            with self.subTest(label=label, abi=abi):
                self.release.return_value = label
                self.libc.return_value.syscall.return_value = abi
                result = portable.report()
                self.assertEqual(result["kernel"], label)
                self.assertEqual(result["landlock_abi"], abi if abi > 0 else None)
                if abi >= 3:
                    self.assertEqual(setup.preflight(), ("apt", "ubuntu"))
                else:
                    problem = f"reports Landlock ABI {abi}" if abi > 0 else "confirm Landlock ABI"
                    with self.assertRaisesRegex(ValueError, problem):
                        setup.preflight()
                    self.assertIn(problem, " ".join(result["guidance"]))
        self.libc.return_value.syscall.assert_called_with(444, 0, 0, 1)

    def test_unsupported_process_does_not_call_landlock(self):
        for obj, name, value in ((self.machine, "return_value", "s390x"), (sys, "byteorder", "big"),
                                 (sys, "platform", "other"), (sys, "maxsize", 2**31 - 1)):
            with self.subTest(setting=name), patch.object(obj, name, value):
                with self.assertRaisesRegex(ValueError, "64-bit Linux"):
                    setup.preflight()
                self.libc.assert_not_called()

    def test_version_and_missing_module_diagnostics(self):
        with patch.object(sys, "version_info", (3, 9)):
            self.assertIn("Python 3.10", portable.platform_problem(portable.scanner_platform()))
        for module in (None, SimpleNamespace(sqlite_version_info=(3, 34, 9))):
            with patch.dict(sys.modules, {"sqlite3": module}):
                self.assertFalse(portable.report()["sqlite_compatible"])
                with self.assertRaisesRegex(ValueError, "SQLite 3.35"):
                    setup.preflight()
        with patch.dict(sys.modules, {"ctypes": None}):
            self.assertIsNone(portable.report()["landlock_abi"])
            with self.assertRaisesRegex(ValueError, "confirm Landlock"):
                setup.preflight()

    def test_process_mode_is_only_a_hint(self):
        for status, mode in (("Seccomp:\t0", 0), ("Seccomp:\t2", 2), ("Seccomp: bad", None),
                             ("Seccomp: 3", None), ("Seccomp: 0\nSeccomp: 2", None), ("", None)):
            self.files["/proc/self/status"] = status
            with self.subTest(status=status):
                report = portable.report()
                self.assertEqual(report["seccomp_mode"], mode)
                self.assertIn("self-test", " ".join(report["guidance"]))
        self.files.clear()
        with patch.object(Path, "is_dir", return_value=False):
            report = portable.report()
            self.assertFalse(report["proc_self_fd"])
            self.assertIsNone(report["seccomp_mode"])
            self.assertIn("procfs", " ".join(report["guidance"]))

    def test_package_install_detects_old_abi_before_changes(self):
        with patch.object(installer, "run", return_value=installer.package.ARCH) as query, \
                patch.object(installer, "version_of", return_value="present"):
            self.libc.return_value.syscall.return_value = 1
            with self.assertRaisesRegex(ValueError, "reports Landlock ABI 1"):
                installer.dependencies()
            query.assert_not_called()
            for abi in (-1, 4):
                self.libc.return_value.syscall.return_value = abi
                with redirect_stderr(io.StringIO()) as output:
                    installer.dependencies()
                self.assertEqual("confirm Landlock" in output.getvalue(), abi < 0)
        self.run.assert_not_called()
