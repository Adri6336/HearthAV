#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Live, unprivileged probes. All input files are temporary fixtures."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

HERE = Path(__file__).resolve().parent

PROBE = r"""
import ctypes, errno, os, socket, subprocess, sys, threading
from pathlib import Path
def denied(call, expected):
    try:
        call()
    except OSError as exc:
        assert exc.errno == expected, exc
    else:
        raise AssertionError("missing restriction")

assert ctypes.CDLL(None).prctl(39, 0, 0, 0, 0) == 1  # PR_GET_NO_NEW_PRIVS
outside, inherited = sys.argv[1:]
assert os.getenv("HOME") == os.getcwd() == os.getenv("TMPDIR")
assert not ({"PROBE_SECRET", "SSH_AUTH_SOCK", "PYTHONPATH"} & set(os.environ))
assert os.getenv("CARGO_NET_OFFLINE") == os.getenv("npm_config_offline") == "true"
assert os.getenv("PIP_NO_INDEX") == "1" and os.getenv("PATH") == "/usr/bin:/bin"
assert not os.read(0, 5)
denied(lambda: os.fstat(int(inherited)), errno.EBADF)
denied(lambda: Path(outside).read_bytes(), errno.EACCES)
denied(lambda: Path(outside).write_bytes(b"changed"), errno.EACCES)
denied(lambda: os.truncate(outside, 0), errno.EACCES)
denied(lambda: os.chmod(outside, 0o600), errno.EPERM)
path_only = os.open(outside, os.O_PATH)
denied(lambda: os.fchmod(path_only, 0o600), errno.EBADF)
os.close(path_only)
denied(lambda: Path("alias").read_bytes(), errno.EACCES)
denied(lambda: os.kill(os.getpid(), 0), errno.EPERM)
if hasattr(os, "pidfd_open"):
    denied(lambda: os.pidfd_open(os.getpid()), errno.EPERM)
for domain, proto in [(socket.AF_INET, socket.SOCK_STREAM), (socket.AF_INET6, socket.SOCK_DGRAM),
                      (socket.AF_UNIX, socket.SOCK_STREAM)]:
    denied(lambda: socket.socket(domain, proto), errno.EPERM)
denied(socket.socketpair, errno.EPERM)
Path("work").mkdir()
Path("result").write_text("ok")
Path("result").rename("work/proof")
assert Path("work/proof").read_text() == "ok"
bits = []
t = threading.Thread(target=lambda: bits.append(1))
t.start()
t.join()
assert bits == [1]
child = "import socket\ntry: socket.socket()\nexcept PermissionError: exit(0)\nexit(2)"
subprocess.run(["/usr/bin/python3", "-I", "-c", child], check=True)
subprocess.run(["/bin/sh", "-c", 'test ! -r /no-such-test-file && echo nested'], check=True)
print("confined")
"""


class Sandbox(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(dir="/tmp")
        cls.addClassCleanup(cls.build.cleanup)
        cls.binary = Path(cls.build.name) / "hearth-sandbox"
        subprocess.run([HERE / "build.sh", cls.binary], check=True)

    def setUp(self):
        work = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(work.cleanup)
        self.project = Path(work.name)
        self.outside = Path(self.build.name) / "private"
        self.outside.write_bytes(b"fixture")

    def run_command(self, path, *args, **kwargs):
        return subprocess.run([self.binary, path, "--", *args], capture_output=True, timeout=15, **kwargs)

    def test_offline_project_and_inherited_filter(self):
        (self.project / "alias").symlink_to(self.outside)
        with self.outside.open("rb") as secret:
            env = dict(os.environ, PROBE_SECRET="fixture", SSH_AUTH_SOCK="fixture", PYTHONPATH="/tmp")
            result = self.run_command(self.project, "/usr/bin/python3", "-IBS", "-c", PROBE,
                                      self.outside, str(secret.fileno()), pass_fds=(secret.fileno(),),
                                      input=b"unused", env=env)
        logs = [file.read_bytes() for file in self.project.glob(".hearth-*.log")]
        self.assertEqual(result.returncode, 0, (result.stderr, logs))
        self.assertFalse(result.stdout)
        self.assertEqual(logs, [b"nested\nconfined\n"])
        self.assertEqual(self.outside.read_bytes(), b"fixture")

    def test_rejects_broad_ambiguous_or_shared_project(self):
        alias = Path(self.build.name + "-alias")
        alias.symlink_to(self.project)
        self.addCleanup(alias.unlink)
        for path in ("/", "/tmp", "/tmp/..", ".", self.project / "..", alias):
            self.assertEqual(self.run_command(path, "/bin/true").returncode, 125)
        self.assertEqual(self.run_command(self.project, "true").returncode, 125)
        self.project.chmod(0o755)
        self.assertEqual(self.run_command(self.project, "/bin/true").returncode, 125)
        self.project.chmod(0o700)
        os.link(self.outside, self.project / "hardlink")
        self.assertEqual(self.run_command(self.project, "/bin/true").returncode, 125)
        (self.project / "hardlink").unlink()
        os.mkfifo(self.project / "pipe")
        self.assertEqual(self.run_command(self.project, "/bin/true").returncode, 125)
        self.assertFalse(list(self.project.glob(".hearth-*.log")))

    def test_status_and_no_shell_expansion(self):
        result = self.run_command(self.project, "/bin/sh", "-c", 'printf "%s" "$1"; exit 42',
                                  "test", "literal $(not-a-command)")
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(next(self.project.glob(".hearth-*.log")).read_text(), "literal $(not-a-command)")

    @unittest.skipUnless(Path("/usr/bin/node").is_file(), "no system Node runtime")
    def test_system_node_build_step(self):
        command = "require('fs').writeFileSync('generated.txt', 'built')"
        result = self.run_command(self.project, "/usr/bin/node", "-e", command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.project / "generated.txt").read_text(), "built")

    @unittest.skipUnless(Path("/usr/bin/pip").is_file(), "no system pip")
    def test_local_wheel(self):
        name = "sample-0.1-py3-none-any.whl"
        with zipfile.ZipFile(self.project / name, "w") as archive:
            archive.writestr("sample.py", "answer = 42\n")
            info = "sample-0.1.dist-info/"
            archive.writestr(info + "METADATA", "Metadata-Version: 2.1\nName: sample\nVersion: 0.1\n")
            archive.writestr(info + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
            archive.writestr(info + "RECORD", "")
        adapter = "pip_offline.py"
        (self.project / adapter).write_bytes((HERE / adapter).read_bytes())
        result = self.run_command(self.project, "/usr/bin/python3", "-I", adapter, "install",
                                  "--no-index", "--no-deps", "--target", "vendor", name)
        self.assertEqual(result.returncode, 0, [f.read_text() for f in self.project.glob(".hearth-*.log")])
        self.assertEqual((self.project / "vendor/sample.py").read_text(), "answer = 42\n")

    def test_seccomp_truncate_gated_on_landlock_abi_3(self):
        harness = Path(self.build.name) / "truncate_probe.c"
        probe_bin = Path(self.build.name) / "truncate_probe"
        harness.write_text(f"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
static _Noreturn void fail(const char *m) {{ fprintf(stderr, "%s\\n", m); _exit(125); }}
#include "{HERE / 'filter.h'}"
int main(int argc, char **argv) {{
    if (argc != 3) return 2;
    int abi = atoi(argv[1]);
    int fd = open(argv[2], O_RDWR | O_CREAT, 0600);
    if (fd < 0) return 3;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return 4;
    restrict_calls(abi);
    int tr = truncate(argv[2], 0);
    int tr_err = errno;
    int ft = ftruncate(fd, 0);
    close(fd);
    if (abi < 3) {{
        if (tr != -1 || tr_err != EPERM) return 10;
        if (ft != 0) return 11;
    }} else {{
        if (tr != 0) return 12;
        if (ft != 0) return 13;
    }}
    return 0;
}}
""")
        subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(harness), "-o", str(probe_bin)], check=True)
        target = self.project / "sample"
        target.write_bytes(b"hello")
        for abi in (1, 2, 3, 4):
            res = subprocess.run([str(probe_bin), str(abi), str(target)],
                                 capture_output=True, timeout=5)
            self.assertEqual(res.returncode, 0, (abi, res.returncode, res.stderr))


if __name__ == "__main__":
    unittest.main()
