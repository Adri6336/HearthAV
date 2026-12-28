# SPDX-License-Identifier: GPL-2.0-only
"""Offline regressions for APT repository isolation in both installer entry points."""
from contextlib import ExitStack
import os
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


_TRUSTED_DIRS = frozenset({"/etc", "/etc/apt", "/etc/apt/sources.list.d", "/etc/apt/mirrors"})


def index(url):
    return f"'{url}/dists/jammy/InRelease' mirror_InRelease 0 \n"


class DistributionSources(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.os_info = {"ID": "pop", "ID_LIKE": "ubuntu debian"}
        stack.enter_context(patch.object(apt.platform, "freedesktop_os_release", return_value=self.os_info))
        self.info = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_size=240)
        self.dir_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_size=4096)

        def _default_lstat(path_self):
            if str(path_self) in _TRUSTED_DIRS:
                return self.dir_info
            return self.info

        self.files = stack.enter_context(patch.object(Path, "lstat", autospec=True, side_effect=_default_lstat))
        stack.enter_context(patch.object(apt.os, "getuid", return_value=1000))
        real_stat = os.stat

        def _fake_stat(path, *args, **kwargs):
            if os.fspath(path) == apt.APT:
                return SimpleNamespace(st_uid=0)
            return real_stat(path, *args, **kwargs)

        stack.enter_context(patch.object(apt.os, "stat", side_effect=_fake_stat))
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
        self.files.side_effect = lambda p: self.dir_info if str(p) in _TRUSTED_DIRS else (
            self.info if str(p) == "/etc/apt/sources.list" else (_ for _ in ()).throw(FileNotFoundError(str(p)))
        )
        self.plan.return_value.stdout = index("https://gb.archive.ubuntu.com/ubuntu") + index("http://security.ubuntu.com")
        self.assertIn("Dir::Etc::sourcelist=/etc/apt/sources.list", apt.command())

    def test_malformed_hostnames_are_rejected(self):
        self.os_info["ID"] = "ubuntu"
        self.os_info["ID_LIKE"] = ""
        for bad_url in (
            "https://.ubuntu.com/ubuntu",
            "https://evil..ubuntu.com/ubuntu",
            "https://ubuntu.com./ubuntu",
            "https://-evil.ubuntu.com/ubuntu",
            "https://evil-.ubuntu.com/ubuntu",
        ):
            with self.subTest(url=bad_url):
                self.plan.return_value.stdout = index(bad_url)
                with self.assertRaisesRegex(ValueError, "distribution-only"):
                    apt.command()

    def _patch_mirror_io(self, content_fn):
        fds = {}
        next_fd = [10000]
        real_open = os.open
        real_fstat = os.fstat
        real_read = os.read
        real_close = os.close

        def fake_open(path, flags, *args, **kwargs):
            if not str(path).startswith("/etc/apt/mirrors/"):
                return real_open(path, flags, *args, **kwargs)
            if not (flags & os.O_NOFOLLOW):
                raise AssertionError("Expected O_NOFOLLOW when opening mirror list")
            data = content_fn(Path(path)).encode("utf-8")
            fd = next_fd[0]
            next_fd[0] += 1
            fds[fd] = [data, False]
            return fd

        def fake_fstat(fd):
            if fd not in fds:
                return real_fstat(fd)
            data, _ = fds[fd]
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_size=len(data))

        def fake_read(fd, n):
            if fd not in fds:
                return real_read(fd, n)
            entry = fds[fd]
            if entry[1]:
                return b""
            entry[1] = True
            return entry[0][:n]

        def fake_close(fd):
            if fd not in fds:
                return real_close(fd)
            fds.pop(fd, None)

        stack = ExitStack()
        stack.enter_context(patch.object(apt.os, "open", side_effect=fake_open))
        stack.enter_context(patch.object(apt.os, "fstat", side_effect=fake_fstat))
        stack.enter_context(patch.object(apt.os, "read", side_effect=fake_read))
        stack.enter_context(patch.object(apt.os, "close", side_effect=fake_close))
        return stack

    def test_debian_mirror_file_list_accepts_distribution_mirrors_and_rejects_third_party_or_unsafe(self):
        self.os_info["ID"] = "debian"
        self.os_info["ID_LIKE"] = ""
        mirror_uri = (
            "'mirror+file:/etc/apt/mirrors/debian.list/dists/trixie/InRelease' mirror_InRelease 0 \n"
            "'mirror+file:/etc/apt/mirrors/debian-security.list/dists/trixie-security/InRelease' sec_InRelease 0 \n"
        )
        self.plan.return_value.stdout = mirror_uri

        def fake_content(path_self):
            if str(path_self).endswith("debian-security.list"):
                return "https://deb.debian.org/debian-security\n"
            return "# Debian official mirror\nhttps://deb.debian.org/debian\tpriority:1\n"

        with self._patch_mirror_io(fake_content):
            self.assertIn("Dir::Etc::sourcelist=/etc/apt/sources.list.d/debian.sources", apt.command())

        # Third-party host and malformed hosts inside mirror list must be rejected.
        for bad_line in ("https://evil.example/debian\n", "https://.debian.org/debian\n", "https://evil..debian.org/debian\n"):
            with self.subTest(bad_line=bad_line), self._patch_mirror_io(lambda _p, line=bad_line: line), \
                    self.assertRaisesRegex(ValueError, "distribution-only"):
                apt.command()

        # Empty mirror list must be rejected.
        with self._patch_mirror_io(lambda _p: "# comment only\n"), \
                self.assertRaisesRegex(ValueError, "distribution-only"):
            apt.command()

        # Traversal or non-/etc/apt/mirrors path must be rejected.
        self.plan.return_value.stdout = (
            "'mirror+file:/tmp/debian.list/dists/trixie/InRelease' mirror_InRelease 0 \n"
        )
        with self._patch_mirror_io(lambda _p: "https://deb.debian.org/debian\n"), \
                self.assertRaisesRegex(ValueError, "distribution-only"):
            apt.command()

        # Writable /etc/apt/mirrors directory must be rejected.
        self.plan.return_value.stdout = mirror_uri
        bad_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0, st_size=4096)

        def bad_mirrors_lstat(p):
            if str(p) == "/etc/apt/mirrors":
                return bad_dir
            if str(p) in _TRUSTED_DIRS:
                return self.dir_info
            return self.info

        with patch.object(Path, "lstat", bad_mirrors_lstat), \
                self._patch_mirror_io(fake_content), \
                self.assertRaisesRegex(ValueError, "distribution-only"):
            apt.command()

    def test_unsafe_parent_directory_is_rejected(self):
        for bad_mode, bad_uid in ((stat.S_IFLNK | 0o777, 0), (stat.S_IFDIR | 0o777, 0), (stat.S_IFDIR | 0o755, 1000)):
            bad_parent = SimpleNamespace(st_mode=bad_mode, st_uid=bad_uid, st_size=4096)

            def _bad_lstat(p, bp=bad_parent):
                if str(p) == "/etc/apt":
                    return bp
                if str(p) in _TRUSTED_DIRS:
                    return self.dir_info
                return self.info

            with self.subTest(mode=bad_mode, uid=bad_uid), \
                    patch.object(Path, "lstat", _bad_lstat), \
                    self.assertRaisesRegex(ValueError, "distribution-only"):
                apt.command()
        self.plan.assert_not_called()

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

    def _lstat_only(self, allowed_paths):
        allowed = set(allowed_paths)

        def _fake(path_self):
            p = str(path_self)
            if p in _TRUSTED_DIRS:
                return self.dir_info
            if p in allowed:
                return self.info
            raise FileNotFoundError(p)

        return _fake

    def test_derivative_distros_accept_official_tuple_sources_and_fallback(self):
        cases = (
            (
                "kali",
                "debian",
                "/etc/apt/sources.list.d/kali.list",
                index("https://http.kali.org/kali"),
                ("/etc/apt/sources.list", index("http://kali.download.kali.org/kali")),
            ),
            (
                "elementary",
                "ubuntu debian",
                "/etc/apt/sources.list.d/elementary.list",
                index("https://packages.elementary.io/appcenter") + index("http://archive.ubuntu.com/ubuntu"),
                ("/etc/apt/sources.list.d/ubuntu.sources", index("https://us.archive.ubuntu.com/ubuntu") + index("https://security.ubuntu.com/ubuntu")),
            ),
            (
                "zorin",
                "ubuntu debian",
                "/etc/apt/sources.list.d/zorin.list",
                index("https://packages.zorinos.com/stable") + index("http://archive.ubuntu.com/ubuntu"),
                ("/etc/apt/sources.list.d/ubuntu.sources", index("https://archive.ubuntu.com/ubuntu")),
            ),
            (
                "mx",
                "debian",
                "/etc/apt/sources.list.d/mx.list",
                index("https://mxrepo.com/mx/repo") + index("https://deb.debian.org/debian"),
                ("/etc/apt/sources.list.d/debian.sources", index("https://deb.debian.org/debian")),
            ),
        )
        for distro, id_like, primary, primary_out, (fallback, fallback_out) in cases:
            self.os_info["ID"] = distro
            self.os_info["ID_LIKE"] = id_like
            with self.subTest(distro=distro, stage="primary"), \
                    patch.object(Path, "lstat", self._lstat_only((primary,))):
                self.plan.return_value.stdout = primary_out
                cmd = apt.command()
                self.assertIn(f"Dir::Etc::sourcelist={primary}", cmd)
                self.assertIn("Dir::Etc::sourceparts=-", cmd)
            with self.subTest(distro=distro, stage="fallback"), \
                    patch.object(Path, "lstat", self._lstat_only((fallback,))):
                self.plan.return_value.stdout = fallback_out
                cmd = apt.command()
                self.assertIn(f"Dir::Etc::sourcelist={fallback}", cmd)
                self.assertIn("Dir::Etc::sourceparts=-", cmd)

        # MX and elementary also accept /etc/apt/sources.list when neither sources.list.d file exists.
        for distro, id_like, out in (
            ("elementary", "ubuntu debian", index("https://packages.elementary.io/os") + index("https://archive.ubuntu.com/ubuntu")),
            ("mx", "debian", index("https://mxrepo.com/mx/repo") + index("https://deb.debian.org/debian")),
        ):
            self.os_info["ID"] = distro
            self.os_info["ID_LIKE"] = id_like
            with self.subTest(distro=distro, stage="legacy_sources_list"), \
                    patch.object(Path, "lstat", self._lstat_only(("/etc/apt/sources.list",))):
                self.plan.return_value.stdout = out
                self.assertIn("Dir::Etc::sourcelist=/etc/apt/sources.list", apt.command())

    def test_derivative_distros_reject_third_party_mixed_and_foreign_urls(self):
        cases = (
            ("kali", "debian", "/etc/apt/sources.list.d/kali.list", "https://http.kali.org/kali",
             ("https://evil.example/deb", "https://deb.debian.org/debian", "https://kali.org.invalid/kali")),
            ("elementary", "ubuntu debian", "/etc/apt/sources.list.d/elementary.list", "https://packages.elementary.io/appcenter",
             ("https://evil.example/deb", "https://deb.debian.org/debian", "https://elementary.io.invalid/repo")),
            ("zorin", "ubuntu debian", "/etc/apt/sources.list.d/zorin.list", "https://packages.zorinos.com/stable",
             ("https://evil.example/deb", "https://deb.debian.org/debian", "http://zorinos.com@other.invalid/repo")),
            ("mx", "debian", "/etc/apt/sources.list.d/mx.list", "https://mxrepo.com/mx/repo",
             ("https://evil.example/deb", "https://archive.ubuntu.com/ubuntu", "https://mxrepo.com.invalid/mx")),
        )
        for distro, id_like, path, good_url, bad_urls in cases:
            self.os_info["ID"] = distro
            self.os_info["ID_LIKE"] = id_like
            for bad_url in bad_urls:
                with self.subTest(distro=distro, bad_url=bad_url), \
                        patch.object(Path, "lstat", self._lstat_only((path,))):
                    self.plan.return_value.stdout = index(good_url) + index(bad_url)
                    with self.assertRaisesRegex(ValueError, "distribution-only"):
                        apt.command()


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
