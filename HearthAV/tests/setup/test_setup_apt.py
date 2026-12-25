# SPDX-License-Identifier: GPL-2.0-only
"""Offline regressions for APT repository isolation in both installer entry points."""
from contextlib import ExitStack
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import setup_apt as apt
import setup_desktop as setup


def index(url):
    return f"'{url}/dists/jammy/InRelease' mirror_InRelease 0 \n"


class DistributionSources(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.os_info = {"ID": "pop", "ID_LIKE": "ubuntu debian"}
        stack.enter_context(patch.object(apt.platform, "freedesktop_os_release", return_value=self.os_info))
        self.info = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_size=240)
        self.files = stack.enter_context(patch.object(Path, "lstat", return_value=self.info))
        system = stack.enter_context(patch.object(apt, "os"))
        system.getuid.return_value = 1000
        system.stat.return_value.st_uid = 0
        self.plan = stack.enter_context(patch.object(subprocess, "run"))
        self.plan.return_value.stdout = index("http://apt.pop-os.org/ubuntu")

    def test_pop_refresh_and_install_ignore_other_repositories_even_when_no_packages_missing(self):
        with patch.object(setup, "missing", return_value=[]), patch.object(setup, "_wait_update_plan", return_value=[]):
            _, commands = setup.native_plan("apt")
        self.plan.assert_called_once()
        probe = self.plan.call_args.args[0]
        self.assertEqual(probe[-2:], ["--print-uris", "update"])
        self.assertIn("Dir::Etc::sourcelist=/etc/apt/sources.list.d/system.sources", probe)
        self.assertIn("Dir::Etc::sourceparts=-", probe)
        self.assertIn("APT::Get::List-Cleanup=false", probe)
        self.assertIn("APT::Update::Error-Mode=any", probe)
        self.assertIn("Dir::Cache::pkgcache=", probe)
        self.assertEqual(commands, [[*probe[:-2], "update"], [*probe[:-2], "-y", "--no-remove", "install",
                                                               "libclamav-dev", "clamav-freshclam"]])

    def test_no_network_fallback_on_mixed_or_unknown_sources(self):
        for url in ("https://persistent.oaistatic.com/codex-app-prod/linux/deb",
                    "https://apt.pop-os.org.invalid/", "http://ubuntu.com@other.invalid", "https://deb.debian.org"):
            with self.subTest(url=url):
                self.plan.return_value.stdout = index("http://apt.pop-os.org/ubuntu") + index(url)
                with self.assertRaisesRegex(ValueError, "distribution-only"):
                    apt.command()
                for request in self.plan.call_args_list:
                    self.assertEqual(request.args[0][-2:], ["--print-uris", "update"])
                    self.assertIn("Dir::Etc::sourceparts=-", request.args[0])
                    self.assertNotIn("debian.sources", str(request.args[0]))

    def test_legacy_and_regional_archive(self):
        self.os_info["ID"] = "ubuntu"
        self.files.side_effect = [FileNotFoundError(), self.info]
        self.plan.return_value.stdout = index("https://gb.archive.ubuntu.com/ubuntu") + index("http://security.ubuntu.com")
        self.assertIn("Dir::Etc::sourcelist=/etc/apt/sources.list", apt.command())

    def test_debian_mirror_file_list_accepts_distribution_mirrors_and_rejects_third_party_or_unsafe(self):
        self.os_info["ID"] = "debian"
        self.os_info["ID_LIKE"] = ""
        mirror_uri = (
            "'mirror+file:/etc/apt/mirrors/debian.list/dists/trixie/InRelease' mirror_InRelease 0 \n"
            "'mirror+file:/etc/apt/mirrors/debian-security.list/dists/trixie-security/InRelease' sec_InRelease 0 \n"
        )
        self.plan.return_value.stdout = mirror_uri
        dir_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_size=4096)

        def fake_lstat(path_self):
            if str(path_self) == "/etc/apt/mirrors":
                return dir_info
            return self.info

        def fake_read_text(path_self, **_kwargs):
            if str(path_self).endswith("debian-security.list"):
                return "https://deb.debian.org/debian-security\n"
            return "# Debian official mirror\nhttps://deb.debian.org/debian\tpriority:1\n"

        with patch.object(Path, "lstat", fake_lstat), patch.object(Path, "read_text", fake_read_text):
            self.assertIn("Dir::Etc::sourcelist=/etc/apt/sources.list.d/debian.sources", apt.command())

        # Third-party host inside mirror list must be rejected.
        with patch.object(Path, "lstat", fake_lstat), \
                patch.object(Path, "read_text", return_value="https://evil.example/debian\n"), \
                self.assertRaisesRegex(ValueError, "distribution-only"):
            apt.command()

        # Empty mirror list must be rejected.
        with patch.object(Path, "lstat", fake_lstat), \
                patch.object(Path, "read_text", return_value="# comment only\n"), \
                self.assertRaisesRegex(ValueError, "distribution-only"):
            apt.command()

        # Traversal or non-/etc/apt/mirrors path must be rejected.
        self.plan.return_value.stdout = (
            "'mirror+file:/tmp/debian.list/dists/trixie/InRelease' mirror_InRelease 0 \n"
        )
        with patch.object(Path, "lstat", fake_lstat), \
                patch.object(Path, "read_text", return_value="https://deb.debian.org/debian\n"), \
                self.assertRaisesRegex(ValueError, "distribution-only"):
            apt.command()

        # Writable /etc/apt/mirrors directory must be rejected.
        self.plan.return_value.stdout = mirror_uri
        bad_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0, st_size=4096)
        with patch.object(Path, "lstat", lambda p: bad_dir if str(p) == "/etc/apt/mirrors" else self.info), \
                patch.object(Path, "read_text", fake_read_text), \
                self.assertRaisesRegex(ValueError, "distribution-only"):
            apt.command()

    def test_unsafe_configuration_is_never_offered_to_apt(self):
        for mode, uid in ((stat.S_IFLNK | 0o777, 0), (stat.S_IFREG | 0o666, 0), (stat.S_IFREG | 0o644, 1000)):
            self.info.st_mode, self.info.st_uid = mode, uid
            with self.subTest(mode=mode, uid=uid), self.assertRaises(ValueError):
                apt.command()
        self.plan.assert_not_called()

    def test_empty_list_and_failed_preview_stop(self):
        self.plan.return_value.stdout = ""
        with self.assertRaises(ValueError):
            apt.command()
        self.plan.side_effect = subprocess.TimeoutExpired("probe", 15)
        with self.assertRaisesRegex(ValueError, "inspect APT"):
            apt.command()

    def test_failed_distribution_update_stops_before_install_or_service_changes(self):
        cmd = apt.command()
        for ui in (False, True):
            with self.subTest(ui=ui), patch.object(setup, "run", side_effect=ValueError("refresh failed")) as run, \
                    patch.object(setup, "_wait_update_plan") as service, self.assertRaisesRegex(ValueError, "refresh"):
                setup.prepare_native(Mock(ui=ui), [[*cmd, "update"], [*cmd, "--no-remove", "install", "gcc"]])
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][-len(cmd)-1:], [*cmd, "update"])
            service.assert_not_called()


class SourceLauncher(unittest.TestCase):
    def test_check_rejects_mutating_actions_before_initialization(self):
        script = Path(__file__).resolve().parents[3] / "install-hearthav.sh"
        # Without the source tree, even a regression cannot start an installation.
        with tempfile.TemporaryDirectory() as work:
            copy = Path(work) / script.name
            copy.write_bytes(script.read_bytes())
            for flag in ("--purge", "--uninstall", "--install-rescue"):
                with self.subTest(flag=flag):
                    result = subprocess.run(["/bin/bash", copy, "--check", flag], capture_output=True,
                                            text=True, timeout=5, stdin=subprocess.DEVNULL)
                    self.assertEqual(result.returncode, 2, result)
                    self.assertIn("--check", result.stderr)
