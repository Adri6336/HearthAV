# SPDX-License-Identifier: GPL-2.0-only
"""Read-only installer and portable observations with synthetic machine snapshots."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import importlib.util
import io
from itertools import product
import json
import os
from pathlib import Path
import runpy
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
        self.tools = {"/usr/bin/apt-get", "/usr/bin/sudo", "/usr/bin/pkexec"}
        enter(patch.object(setup.setup_apt, "command", return_value=[setup.setup_apt.APT, "-o", "Dir::Etc::sourceparts=-"]))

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
        home = Path("/home/fixture")
        enter(patch.dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / ".config")))
        enter(patch.object(setup, "APP", home / ".local/share/hearthav-desktop"))
        enter(patch.object(setup, "SHORTCUT", home / ".local/share/applications/hearthav-desktop.desktop"))
        enter(patch.object(setup.steam, "DATABASE", home / ".local/share/hearthav-definitions"))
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
        self.assertIn("procfs", self.guided()[1])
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

    def test_public_preview_with_inert_package_and_systemd_transcripts(self):
        families = {"ubuntu": "apt", "debian": "apt", "pop": "apt", "linuxmint": "apt",
                    "fedora": "dnf", "steamos": "steam", "arch": "other"}
        self.tools.update({"/usr/bin/dnf", setup.steam.PODMAN})
        args = SimpleNamespace(check=True, remove=False)

        def query(command, **kwargs):
            if command[0] == setup.SYSTEMCTL:
                self.assertIn("show", command)
                units = [f"Id={unit}\nLoadState=not-found\nActiveState=inactive\nUnitFileState="
                         for unit in (setup.UPDATER, setup.TIMER, setup.ONCE)]
                if not absent:
                    units[0] = f"Id={setup.UPDATER}\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled"
                return SimpleNamespace(returncode=0, stdout="\n\n".join(units) + "\n")
            apt = family == "apt"
            self.assertEqual(command[0], "/usr/bin/dpkg-query" if apt else "/usr/bin/rpm")
            self.assertEqual(tuple(command[-len(names):]), names)
            arch = setup.DEBIAN_ARCHES[cpu] if apt else cpu
            data = "".join(f"{pkg}\t{arch}\tinstalled\n" for pkg in names if pkg not in absent)
            if apt:
                error = "".join(f"dpkg-query: no packages found matching {pkg}\n" for pkg in absent)
                return SimpleNamespace(returncode=int(bool(absent)), stdout=data, stderr=error)
            data += "".join(f"package {pkg} is not installed\n" for pkg in absent)
            return SimpleNamespace(returncode=len(absent), stdout=data, stderr="")

        self.run.side_effect = query
        cases = product(families, setup.DEBIAN_ARCHES, (-1, 1, 3, 4), (False, True), (566, 4096))
        for distro, cpu, abi, missing, ram in cases:
            with self.subTest(distro=distro, cpu=cpu, abi=abi, missing=missing, ram=ram):
                family = families[distro]
                names = setup.PACKAGES.get(family, ())
                absent = [n for n in names if missing and n in
                          ("gcc", "libclamav-dev", "clamav-devel", "clamav-freshclam")]
                self.machine.return_value = cpu
                self.libc.return_value.syscall.return_value = abi
                self.files["/proc/meminfo"] = f"MemAvailable: {ram * 1024} kB\n"
                self.run.reset_mock()
                with patch.object(portable.platform, "freedesktop_os_release", return_value={"ID": distro}), \
                        redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                    status = setup.execute(setup.Guide(True), args)
                result = out.getvalue() + err.getvalue()
                self.assertIn("No changes made.", result)
                if family == "other" or abi < 3:
                    self.assertEqual(status, 1)
                    self.run.assert_not_called()
                    continue
                self.assertEqual(status, 0)
                self.assertEqual(self.run.call_count, 0 if family == "steam" else 2)
                self.assertEqual("566 MiB" in result, ram == 566)
                self.assertEqual("administrator approval" in result, family != "steam")
                for package in absent:
                    self.assertIn(package, result)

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

    def test_enterprise_linux_package_sources_are_explicit_before_setup(self):
        self.tools.add("/usr/bin/dnf")
        info = {"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "10.3"}
        with patch.object(portable.platform, "freedesktop_os_release", return_value=info):
            status, out, _, install = self.guided()
            self.assertEqual(status, 0)
            self.assertIn("EPEL", out)
            self.assertIn("doesn’t add", out)
            install.assert_not_called()
            status, _, guide, _ = self.guided(check=False, wizard=True, packages=False)
            self.assertEqual(status, 0)
            self.assertIn("EPEL", guide.configure.call_args.kwargs["advice"])
        with patch.object(portable.platform, "freedesktop_os_release", return_value={"ID": "fedora"}):
            self.assertNotIn("EPEL", self.guided()[1])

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
        self.tools.add("/usr/bin/pkexec")
        for wizard in (True, False):
            self.assertEqual(self.guided(check=False, wizard=wizard)[0], 0)
        self.assertIn("request administrator approval", self.guided()[1])

    def test_memory_warnings_reach_plans_without_blocking_installation(self):
        for available, threshold in ((0, True), (566, True), (768, True), (1024, True), (1025, False), (4096, False)):
            with self.subTest(available=available):
                self.files["/proc/meminfo"] = f"MemAvailable: {available * 1024} kB\nSwapFree: 0 kB\n"
                report = portable.report()
                self.assertEqual(report["memory"]["available_mib"], available)
                note = portable.memory_advice(report["memory"])
                self.assertEqual(bool(note), threshold)
                status, out, _, install = self.guided()
                self.assertEqual(status, 0)
                self.assertIn("still need testing", out)
                install.assert_not_called()
                status, _, guide, install = self.guided(check=False)
                self.assertEqual(status, 0)
                install.assert_not_called()
                status, _, wizard, install = self.guided(check=False, wizard=True)
                self.assertEqual(status, 0)
                self.assertEqual(wizard.configure.call_args.kwargs["advice"], note)
                install.assert_called_once()
                if note:
                    self.assertIn(f"{available} MiB", note)
                    self.assertIn(note, out)
                    self.assertIn(note, report["guidance"])
                    self.assertIn(note, guide.message.call_args.args[0])
                    with patch.object(installer, "run", return_value=installer.package.ARCH), \
                            patch.object(installer, "version_of", return_value="present"), \
                            redirect_stderr(io.StringIO()) as package:
                        installer.dependencies()
                    self.assertIn(note, package.getvalue())

    def test_relocated_folder_guidance_preserves_plans_and_omits_the_private_path(self):
        self.tools.add(setup.steam.PODMAN)
        self.files["/proc/meminfo"] = "MemAvailable: 786432 kB\n"
        home = Path.home()
        other = str(home / "Private settings")
        for system in ("ubuntu", "steamos"):
            for config in (None, "", str(home / ".config"), str(home / ".config") + "/", other):
                with self.subTest(system=system, config=config), patch.dict(os.environ), patch.object(
                        portable.platform, "freedesktop_os_release", return_value={"ID": system}):
                    if config is None:
                        os.environ.pop("XDG_CONFIG_HOME")
                    else:
                        os.environ["XDG_CONFIG_HOME"] = config
                    check, output, _, preview_install = self.guided()
                    prompt, _, terminal, declined = self.guided(check=False)
                    start, _, wizard, approved = self.guided(check=False, wizard=True)
                    self.assertEqual((check, prompt, start), (0, 0, 0))
                    preview_install.assert_not_called()
                    declined.assert_not_called()
                    approved.assert_called_once()
                    self.assertEqual(approved.call_args.args[-1], setup.Options(watch=system != "steamos"))
                    self.assertEqual(setup.unit_path().parent, home / ".config/systemd/user")
                    advice = wizard.configure.call_args.kwargs["advice"]
                    for text in (output, terminal.message.call_args.args[0], advice or ""):
                        self.assertIn("768 MiB", text)
                        self.assertNotIn(other, text)
                        self.assertEqual("XDG_CONFIG_HOME" in text, config == other)
                        if config == other:
                            self.assertIn("~/.config/user-dirs.dirs", text)
                            self.assertIn("Scan a folder", text)
                            self.assertEqual("~/.config/systemd/user" in text, system != "steamos")
                            self.assertIn(advice, text)

    def test_visible_cgroup_limits_remain_distinct_from_available_ram(self):
        self.files.update({"/proc/meminfo": "MemAvailable: 4194304 kB\n", "/proc/self/cgroup": "0::/user/session",
                           "/sys/fs/cgroup/memory.max": "max", "/sys/fs/cgroup/user/memory.max": str(768 * 1024**2),
                           "/sys/fs/cgroup/user/session/memory.max": str(2048 * 1024**2)})
        self.assertEqual(portable.memory_snapshot(), {"available_mib": 4096, "visible_cgroup_max_mib": 768})
        self.assertIn("limit of about 768 MiB", self.guided()[1])
        del self.files["/sys/fs/cgroup/user/session/memory.max"]
        self.assertIn("768 MiB", self.guided()[1])
        self.files["/proc/self/cgroup"] = "0::/"
        self.files["/sys/fs/cgroup/memory.max"] = str(512 * 1024**2)
        self.assertIn("limit of about 512 MiB", self.guided()[1])
        for invalid in ("0::/../other", "0::/user\n0::/other", "0::/" + "level/" * 65, "1:memory:/v1"):
            with self.subTest(group=invalid):
                self.files["/proc/self/cgroup"] = invalid
                self.assertIsNone(portable.memory_snapshot()["visible_cgroup_max_mib"])

    def test_missing_or_ambiguous_memory_never_becomes_a_capacity_claim(self):
        self.files["/proc/self/cgroup"] = "0::/"
        for row in ("", "2 bytes", "-1 kB", "5", "0 kB\nMemAvailable: 2048 kB", "x kB", "1"*24 + " kB"):
            self.files["/proc/meminfo"] = "MemAvailable: " + row
            for limit in ("max", "-1", "unknown"):
                with self.subTest(row=row, limit=limit):
                    self.files["/sys/fs/cgroup/memory.max"] = limit
                    self.assertEqual(portable.memory_snapshot(), {"available_mib": None, "visible_cgroup_max_mib": None})
        self.files.clear()
        status, out, _, _ = self.guided()
        self.assertEqual(status, 0)
        self.assertIn("RAM is unknown", out)
        self.assertIn("RAM is unknown", " ".join(portable.report()["guidance"]))
        self.guided(check=False, wizard=True)[-1].assert_called_once()

    def test_wizard_displays_the_advisory_before_the_install_button(self):
        self.files["/proc/meminfo"] = "MemAvailable: 512000 kB\n"
        _, _, guide, _ = self.guided(check=False, wizard=True)
        choice = guide.configure.call_args
        note = choice.kwargs["advice"]
        self.assertIn("500 MiB", note)
        # Run the actual wizard page builder with inert widgets and no display.
        libs = {"gi": Mock(), "gi.repository": Mock(), "alloy": Mock(), "voices": Mock()}
        spec = importlib.util.spec_from_file_location("wizard_fixture", portable.ROOT / "setup_ui.py")
        ui = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, libs):
            spec.loader.exec_module(ui)
            wizard = Mock()
            wizard.ask.side_effect = lambda draw: draw()
            with patch.object(ui, "label", side_effect=lambda text, *_: text):
                ui.Wizard.configure(wizard, *choice.args, **choice.kwargs)
        calls = wizard.mock_calls
        advisory = next(i for i, call in enumerate(calls) if call[0] == "body.add" and call.args[0] == note)
        install = next(i for i, call in enumerate(calls) if call[0] == "button" and call.args[0] == "Install HearthAV")
        self.assertLess(advisory, install)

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

    def test_inaccessible_optional_directories_and_worker_do_not_abort_the_report(self):
        with patch.object(Path, "is_dir", side_effect=PermissionError()), \
                patch.object(Path, "is_file", side_effect=PermissionError()), \
                patch.object(sys, "argv", ["portable"]), redirect_stdout(io.StringIO()) as out:
            portable.main()
        report = json.loads(out.getvalue())
        self.assertIsNone(report["proc_self_fd"])
        self.assertIsNone(report["systemd"])
        self.assertIn("permissions", report["worker"])
        self.assertEqual(report["landlock_abi"], 4)

        def directory(path):
            if str(path) == "/proc/self/fd":
                raise PermissionError
            return True

        with patch.object(Path, "is_dir", new=directory):
            status, out, _, _ = self.guided()
            self.assertEqual(status, 0)
            self.assertIn("procfs", out)

    def test_unreadable_alternate_helper_preserves_selected_route(self):
        for denied, wizard in (("/usr/bin/pkexec", False), ("/usr/bin/sudo", True)):
            def tool(path):
                if str(path) == denied:
                    raise PermissionError
                return str(path) in self.tools

            with self.subTest(denied=denied), patch.object(Path, "is_file", new=tool):
                self.assertEqual(self.guided(check=False, wizard=wizard)[0], 0)
                self.assertEqual(self.guided(check=False, wizard=not wizard)[0], 1)

    def test_optional_desktop_loader_failure_leaves_cli_diagnostics(self):
        self.libc.return_value.syscall.return_value = 1
        gi = Mock(require_version=Mock(side_effect=OSError("fixture loader unavailable")))
        with patch.dict(sys.modules, {"gi": gi}), patch.dict(os.environ, DISPLAY="fixture"), \
                patch.object(os, "umask"), patch.object(sys, "path", sys.path.copy()), \
                patch.object(sys, "argv", ["setup_desktop.py"]), redirect_stderr(io.StringIO()) as out:
            sys.modules.pop("setup_ui", None)
            report = portable.report()
            self.assertFalse(report["gtk"])
            self.assertEqual(report["landlock_abi"], 1)
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_path(setup.__file__, run_name="__main__")
            self.assertEqual(stopped.exception.code, 1)
        self.assertIn("reports Landlock ABI 1", out.getvalue())
        self.run.assert_not_called()

    def test_public_report_distinguishes_worker_and_signature_errors(self):
        self.tools.add(str(portable.ROOT / "hearth-engine"))
        directory = Path("/db")

        from scanner import missing_definitions, stamp

        def report(worker, stamps):
            scanner = SimpleNamespace(database_directory=Mock(side_effect=[worker]),
                                      database_stamp=Mock(side_effect=[stamps]),
                                      missing_definitions=missing_definitions)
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
                result = report(directory, [(name, stamp(Path(__file__).stat())) for name in names])
                self.assertEqual(result["databases"], names)
                self.assertEqual("FreshClam" in " ".join(result["guidance"]), len(names) < 3)
                self.assertIn("self-test", " ".join(result["guidance"]))
        self.run.assert_not_called()
