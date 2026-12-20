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

    def test_missing_or_non_executable_manager(self):
        for system, executable in (("ubuntu", "/usr/bin/apt-get"), ("fedora", "/usr/bin/dnf"),
                                   ("steamos", setup.steam.PODMAN)):
            with self.subTest(system=system), patch.object(
                    portable.platform, "freedesktop_os_release", return_value={"ID": system}):
                self.tools = set()
                with self.assertRaises(ValueError):
                    setup.preflight()
                self.tools.add(executable)
                with patch.object(os, "access", return_value=False):
                    with self.assertRaises(ValueError):
                        setup.preflight()
                self.assertEqual(setup.preflight()[1], system)
        self.run.assert_not_called()

    def guided(self, *, check=True, wizard=False, packages=True):
        args = SimpleNamespace(check=check, remove=False)
        guide = Mock(ui=wizard, wizard=wizard)
        guide.message.return_value = False
        plan = (["gcc"], [["/usr/bin/apt-get", "install", "gcc"]]) if packages else ([], [])
        with patch.object(setup, "existing", return_value=False), \
                patch.object(setup, "current_options", return_value=setup.Options()), \
                patch.object(setup, "native_plan", return_value=plan), \
                patch.object(setup, "install") as install, redirect_stdout(io.StringIO()) as out:
            status = setup.execute(guide, args)
        self.run.assert_not_called()
        return status, out.getvalue(), guide, install

    def test_approval_checks_only_apply_to_planned_administrator_steps(self):
        self.tools = {"/usr/bin/apt-get"}
        for check, wizard in ((True, False), (False, False), (False, True)):
            with self.subTest(check=check, wizard=wizard):
                status, _, guide, install = self.guided(check=check, wizard=wizard)
                self.assertEqual(status, 1)
                self.assertIn("sudo or pkexec", guide.message.call_args.args[0])
                install.assert_not_called()
                status, out, guide, install = self.guided(check=check, wizard=wizard, packages=False)
                self.assertEqual(status, 0)
                self.assertNotIn("administrator approval", out)
                if check:
                    self.assertIn("No changes made", out)
                self.assertEqual(install.called, wizard)

    def test_approval_preview_identifies_a_single_available_route(self):
        for helper, route, wizard in (("pkexec", "graphical", True), ("sudo", "--terminal", False)):
            with self.subTest(helper=helper):
                self.tools = {"/usr/bin/apt-get", "/usr/bin/" + helper}
                status, out, _, install = self.guided()
                self.assertEqual(status, 0)
                self.assertIn(route, out)
                install.assert_not_called()
                status, _, guide, install = self.guided(check=False, wizard=not wizard)
                self.assertEqual(status, 1)
                self.assertIn(route, guide.message.call_args.args[0])
                install.assert_not_called()
                status, _, guide, install = self.guided(check=False, wizard=wizard)
                self.assertEqual(status, 0)
                # Model the wizard agreeing and the terminal prompt declining.
                self.assertEqual(install.called, wizard)

    def test_development_metadata_is_optional(self):
        self.which.return_value = "/usr/bin/pkg-config"
        for reply in (FileNotFoundError(), subprocess.TimeoutExpired("pkg-config", 5),
                      UnicodeError(), Mock(returncode=1, stdout="1.4.6\n"), Mock(returncode=0, stdout=""),
                      Mock(returncode=0, stdout="1.4\nunexpected"), Mock(returncode=0, stdout="1.4." + "0"*80)):
            with self.subTest(reply=reply):
                self.run.side_effect = [reply]
                report = portable.report()
                self.assertIsNone(report["clamav_pkg_config"])
                self.assertEqual(report["landlock_abi"], 4)
                self.assertIn("optional pkg-config", " ".join(report["guidance"]))
        for value, targeted in (("1.4.6", True), ("1.5.5-1", True), ("1.2.0", False), ("1.40.0", False)):
            with self.subTest(value=value):
                self.run.side_effect = [Mock(returncode=0, stdout=value + "\n")]
                report = portable.report()
                self.assertEqual(report["clamav_pkg_config"], value)
                self.assertEqual("differs" in " ".join(report["guidance"]), not targeted)
                self.assertEqual(self.run.call_args.args[0], ["/usr/bin/pkg-config", "--modversion", "libclamav"])
                self.assertEqual(self.run.call_args.kwargs["timeout"], 5)
        self.which.return_value = None
        self.assertIn("C compiler", " ".join(portable.report()["guidance"]))

    def test_public_report_distinguishes_worker_and_signature_errors(self):
        self.tools.add(str(portable.ROOT / "hearth-engine"))
        directory = Path("/db")

        def report(worker, stamps):
            scanner = SimpleNamespace(database_directory=Mock(side_effect=[worker]),
                                      database_stamp=Mock(side_effect=[stamps]))
            with patch.dict(sys.modules, {"scanner": scanner}), patch.object(sys, "argv", ["portable"]), \
                    redirect_stdout(io.StringIO()) as output:
                portable.main()
            return json.loads(output.getvalue())

        failed = report(FileNotFoundError(), ())
        self.assertIsNone(failed["signature_directory"])
        self.assertIn("worker", failed["worker"])
        denied = report(directory, PermissionError())
        self.assertNotIn("worker", denied)
        self.assertEqual(denied["signature_directory"], "/db")
        self.assertIn("permissions", " ".join(denied["guidance"]))
        for names in ([], ["main.cvd", "bytecode.cvd"], ["main.cld", "daily.cvd", "bytecode.cld"]):
            with self.subTest(names=names):
                result = report(directory, [(name, ()) for name in names])
                self.assertEqual(result["databases"], names)
                self.assertEqual("FreshClam" in " ".join(result["guidance"]), len(names) < 3)
                self.assertIn("self-test", " ".join(result["guidance"]))
        self.run.assert_not_called()
