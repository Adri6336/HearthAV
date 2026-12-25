#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Real unprivileged path and event checks. Never request kernel permission events."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import scanner


@unittest.skipUnless(shutil.which("cc") and os.getuid(), "requires unprivileged C compiler")
class DirectoryPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.binary = Path(tmp.name)/"fixture"
        subprocess.run(["cc", "-std=c11", "-O2", "-D_FORTIFY_SOURCE=2", "-Wall", "-Wextra",
                        "-Werror", str(ROOT/"tests/native/test_shield.c"), "-o", cls.binary], check=True)

    def check(self, setting, gap=False, unsafe=False, churn=False):
        with tempfile.TemporaryDirectory() as directory, patch.object(scanner, "HOME", Path(directory)), \
                patch.object(audit, "HOME", Path(directory)):
            home = scanner.HOME
            for name in ("Downloads", "Incoming folder", ".config"):
                (home/name).mkdir(mode=0o700)
            config = home/".config/user-dirs.dirs"
            if isinstance(setting, bytes):
                config.write_bytes(setting)
            else:
                config.write_text(setting.replace("ABSOLUTE_HOME", directory))
            config.chmod(0o666 if unsafe else 0o600)
            if gap:
                self.assertIsNone(scanner.response_root())
            else:
                self.assertEqual(scanner.xdg_dirs("Downloads"), [home/"Incoming folder"])
                self.assertEqual(scanner.response_root(), home/"Incoming folder")
                self.assertEqual(audit.location(os.fsencode(home/"Incoming folder/fixture")), "downloads")
            result = subprocess.run([self.binary, directory], cwd=home, capture_output=True, timeout=5,
                                    env={"CHURN": "1"} if churn else {})
            self.assertEqual(result.returncode, 2 if gap else 0, result.stderr)

    def test_slots_reused_across_deletion_and_subtree_moves(self):
        self.check('XDG_DOWNLOAD_DIR="$HOME/Incoming folder"\n', churn=True)

    def test_no_unintended_mark_when_external_or_inaccessible(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home/"Downloads").mkdir(mode=0o700)
            def verify(code):
                result = subprocess.run([self.binary, directory], cwd=home, capture_output=True,
                                        timeout=5, env={"DEFAULT": "1"})
                self.assertEqual(result.returncode, code, result.stderr)
            verify(0)
            config = home/".config"
            config.mkdir(mode=0o700)
            verify(0)
            settings = config/"user-dirs.dirs"
            settings.write_text('XDG_DOWNLOAD_DIR="/srv/hearthav/1000/Downloads"\n')
            settings.chmod(0o600)
            verify(2)
            config.rename(home/"elsewhere")
            config.symlink_to("elsewhere")
            verify(2)

    def test_custom_root_and_directory_events(self):
        for prefix in ("$HOME", "ABSOLUTE_HOME"):
            self.check(f'# fixture\nXDG_DOWNLOAD_DIR="{prefix}/Incoming folder"\n')

    def test_nested_root_pins_stop_after_ancestor_moves(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home/".config").mkdir(mode=0o700)
            (home/"outer").mkdir(mode=0o700)
            (home/"outer/inner").mkdir(mode=0o700)
            config = home/".config/user-dirs.dirs"
            config.write_text('XDG_DOWNLOAD_DIR="$HOME/outer/inner"\n')
            config.chmod(0o600)
            for mode, status in ((0o777, 2), (0o700, 0)):
                (home/"outer").chmod(mode)
                result = subprocess.run([self.binary, directory], cwd=home, capture_output=True,
                                        timeout=5, env={"NESTED": "1"})
                self.assertEqual(result.returncode, status, result.stderr)

    def test_xdg_requires_valid_utf8_even_in_comments(self):
        suffix = b'\nXDG_DOWNLOAD_DIR="$HOME/Incoming folder"\n'
        self.check("# é 🌍".encode() + suffix)
        for invalid in (b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xef"):
            self.check(b"#" + invalid + suffix, gap=True)

    def test_settings_removed_mid_read(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(scanner, "HOME", Path(directory)):
            config = scanner.HOME/".config/user-dirs.dirs"
            config.parent.mkdir()
            config.write_text('XDG_DOWNLOAD_DIR="$HOME/Inbox"\n')
            config.chmod(0o600)
            with patch.object(Path, "lstat", side_effect=FileNotFoundError):
                self.assertIsNone(scanner.response_root())

    def test_ambiguous_roots_never_expand_enforcement(self):
        for path in ("$HOME", "$HOME/", "/", "/tmp", "$HOME/../other", "$HOME/.config",
                     "$HOME/Incoming folder/..", "relative", "$HOME//Downloads"):
            with self.subTest(path=path):
                self.check(f'XDG_DOWNLOAD_DIR="{path}"\n', gap=True)
        self.check('XDG_DOWNLOAD_DIR="$HOME/Incoming folder"\n'*2, gap=True)
        self.check('XDG_DOWNLOAD_DIR="$HOME/Incoming folder"\n', gap=True, unsafe=True)


if __name__ == "__main__":
    unittest.main()
