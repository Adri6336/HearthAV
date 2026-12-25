#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the voluntary Python read policy only in disposable child processes."""
import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import script_guest as guest


CHILD = r"""
from pathlib import Path
import os, sys
sys.path.insert(0, sys.argv[1])
import _paths
import script_guest as g
import preservation
if g.LIBC.syscall(g.CREATE, None, 0, 1) < 3:
    sys.exit(77)
home = Path(sys.argv[2])
extra = int(sys.argv[3])
g.streams()
if sys.argv[4] == "inline":
    g.restrict(None)
else:
    code = g.selected(home, sys.argv[4])
    exec(compile(code, "<fixture>", "exec"), {})
import json
assert not os.read(0, 1)
try:
    os.fstat(extra)
except OSError as e:
    assert e.errno == 9
else:
    raise RuntimeError("Inherited file still open")
for target in (home / "Downloads/data", home / g.WORK / "other.py",
               home / g.WORK / "alias", home / "srv/hearthav/1000/Downloads/data"):
    try:
        target.read_bytes()
    except PermissionError:
        continue
    raise RuntimeError("Unexpected file access")
print(json.dumps(73))
"""


class PythonIntake(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.folder = self.home / guest.WORK
        folder = self.home
        for name in guest.WORK.parts:
            folder /= name
            folder.mkdir(mode=0o700)
        self.script = self.folder / "test.py"
        self.script.write_text("print(19)")
        self.script.chmod(0o600)
        self.download = self.home / "Downloads/data"
        for target in (self.download, self.home / "srv/hearthav/1000/Downloads/data", self.folder / "other.py"):
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_text("data")
        (self.folder / "alias").symlink_to(self.download)

    def child(self, source, *, stdout=subprocess.PIPE):
        if os.getuid() == 0:
            self.skipTest("Use a regular account")
        with self.download.open("rb") as inherited:
            fd = inherited.fileno()
            result = subprocess.run(["/usr/bin/python3", "-IBS", "-c", CHILD, _paths.TESTS_ROOT, self.home, str(fd), source],
                                    stdin=inherited, pass_fds=(fd,), stdout=stdout, stderr=subprocess.PIPE,
                                    env={"HOME": str(self.home)}, timeout=10)
        if result.returncode == 77:
            self.skipTest("Landlock ABI 3 unavailable")
        return result

    def test_stdin_and_extra_fd_closed_and_inputs_denied(self):
        for source, expected in (("inline", b"73\n"), (self.script, b"19\n73\n")):
            with self.subTest(source=source):
                result = self.child(source)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    def test_regular_output_refused(self):
        with (self.home / "output").open("wb") as stream:
            result = self.child("inline", stdout=stream)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.home / "output").read_bytes(), b"")

    def test_alias_and_shared_inputs_refused_before_activation(self):
        link = self.folder / "link.py"
        link.symlink_to(self.script)
        with patch.object(guest, "restrict") as activate:
            for name in (link, self.download, self.folder / "../other.py", "relative.py"):
                with self.assertRaises((OSError, ValueError)):
                    guest.selected(self.home, str(name))
            self.script.chmod(0o620)
            with self.assertRaises(ValueError):
                guest.selected(self.home, str(self.script))
            self.script.chmod(0o600)
            os.link(self.script, self.home / "other")
            with self.assertRaises(ValueError):
                guest.selected(self.home, str(self.script))
            activate.assert_not_called()

    def test_unavailable_landlock_refused(self):
        with patch.object(guest.LIBC, "syscall", return_value=-1), \
             patch.object(guest.ctypes, "get_errno", return_value=errno.ENOSYS), self.assertRaises(OSError):
            guest.restrict(None)
        with patch.object(guest.LIBC, "syscall", return_value=2), self.assertRaises(ValueError):
            guest.restrict(None)


if __name__ == "__main__":
    unittest.main()
