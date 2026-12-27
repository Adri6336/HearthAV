#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Offline policy and dispatch tests. Never enter, load or replace a profile."""
from contextlib import nullcontext
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).parent
render = runpy.run_path(str(HERE / "profile.py"))["render"]
launch = runpy.run_path(str(HERE / "hearthav-session"))["launch"]
session = launch.__globals__
HOME = Path("/home/alex")
PYTHON = "/usr/lib/hearthav-session/bin/python3"
NAME = "hearthav-session-alex"
PARSER = Path("/usr/sbin/apparmor_parser")
ABI = Path("/etc/apparmor.d/abi/3.0")


class Template(unittest.TestCase):
    def test_target(self):
        self.assertEqual(render("alex"), (HERE / NAME).read_bytes())
        for name in ("alex", "_abc", "qa_user-2", "a"*31):
            policy = render(name).decode("ascii")
            self.assertIn(f"profile hearthav-session-{name} flags=(mediate_deleted) {{", policy)
            self.assertIn(f"peer=hearthav-session-{name},", policy)
            self.assertIn("/** pix,", policy)
            self.assertEqual([s.strip() for s in policy.splitlines() if "deny " in s],
                             [f"deny /home/{name}/Downloads/** mx,"])

    def test_reject_metacharacters_and_special_names(self):
        for name in ("", "root", "nobody", "1", "A", "a.b", "a/b", "*", "a\n", "a"*32, "{a,b}"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                render(name)

    @unittest.skipUnless(PARSER.is_file() and ABI.is_file(), "AppArmor 3 parser and ABI required")
    def test_offline_parser(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "policy"
            # Pin both feature sets to the supplied ABI and disable all cache
            # access and kernel loads. Never infer a live host's policy.
            cmd = [PARSER, "--config-file", "/dev/null", "-K", "-Q", "-M", ABI]
            for user in ("alex", "_abc", "qa_user-2"):
                source.write_bytes(render(user))
                names = subprocess.check_output([*cmd, "-N", source], text=True, timeout=10)
                self.assertEqual(names.splitlines(), ["hearthav-session-" + user])
                self.assertTrue(subprocess.check_output([*cmd, "-S", source], timeout=10))


class Session(unittest.TestCase):
    def setUp(self):
        runtime = SimpleNamespace(implementation=SimpleNamespace(cache_tag="cpython-310"))
        change = patch.dict(session, sys=runtime)
        change.start()
        self.addCleanup(change.stop)

    def test_runtime_changed(self):
        # CPython 3.12+ is supported, while matching only the active minor version.
        session["sys"].implementation.cache_tag = "cpython-312"
        self.assertEqual(session["command_path"]("/usr/bin/python3"), PYTHON)
        self.assertEqual(session["command_path"]("/usr/bin/python3.12"), PYTHON)
        # Pre-3.10 and non-CPython runtimes must be rejected.
        for bad_tag in ("cpython-39", "pypy-310", ""):
            session["sys"].implementation.cache_tag = bad_tag
            with self.assertRaisesRegex(ValueError, "system CPython 3.10 or newer"):
                session["command_path"]("/usr/bin/python3")

    def test_account(self):
        for uid, name, accepted in ((999, "alex", False), (1000, "alex", True),
                                    (59999, "_alex-2", True), (60513, "homed", True),
                                    (65533, "high", True), (65534, "alex", False),
                                    (1000, "a/lex", False), (1000, "A", False)):
            home = "/home/" + name
            fake = SimpleNamespace(getuid=lambda: uid, getresuid=lambda: (uid,)*3,
                                   getgid=lambda: 1000, getresgid=lambda: (1000,)*3, environ={"HOME": home})
            pwd = SimpleNamespace(getpwuid=lambda _: SimpleNamespace(pw_name=name, pw_dir=home))
            caps = "CapInh:\t0000\nCapEff:\t0000\nCapPrm:\t0000\nCapAmb:\t0000\n"
            with self.subTest(uid=uid, name=name), patch.dict(session, os=fake, pwd=pwd), \
                    patch.object(Path, "read_text", return_value=caps) as status:
                if accepted:
                    self.assertEqual(session["account"](), (name, Path(home)))
                    status.return_value = caps.replace("CapEff:\t0000", "CapEff:\t0001")
                    with self.assertRaisesRegex(ValueError, "capabilities"):
                        session["account"]()
                else:
                    with self.assertRaises(ValueError):
                        session["account"]()

    def test_selection(self):
        for name in ("python3", "python3.10", "/usr/bin/python3", "/bin/python3", "/usr/bin/python3.10",
                     "/bin/python3.10"):
            self.assertEqual(session["command_path"](name), PYTHON)
        with patch("shutil.which", return_value="/opt/alias"), patch("os.path.samefile", return_value=True):
            self.assertEqual(session["command_path"]("/opt/alias"), PYTHON)
        with patch("shutil.which", side_effect=lambda name, **_: name), patch("os.path.samefile", return_value=False):
            for name in ("python3.12", "/bin/python3.9", "/usr/bin/python3.11", "/usr/bin/./python3.14"):
                with self.assertRaisesRegex(ValueError, "unsupported system Python"):
                    session["command_path"](name)
            self.assertEqual(session["command_path"]("/usr/bin/true"), "/usr/bin/true")

    def test_scope(self):
        guard = Mock()
        scanner = Mock()
        mounts = Mock(directory=nullcontext)
        mounts.mount.return_value = b"42"
        marker = Mock()
        marker.read_text.return_value = render("alex").decode("ascii")
        scanner.response_root.return_value = HOME / "Downloads"
        with patch.dict(sys.modules, guard=guard, scanner=scanner, preservation=mounts), \
                patch.dict(session, PROFILE=marker):
            scope = session["scope"]
            guard.verify.return_value = {"ok": False}
            with self.assertRaisesRegex(ValueError, "integrity"):
                scope("alex", HOME)
            marker.read_text.assert_not_called()
            guard.verify.return_value = {"ok": True}
            self.assertEqual(scope("alex", HOME), NAME)
            with self.assertRaisesRegex(ValueError, "different account"):
                scope("bob", Path("/home/bob"))
            scanner.response_root.return_value = HOME / "Other"
            with self.assertRaisesRegex(ValueError, "literal"):
                scope("alex", HOME)
            scanner.response_root.return_value = HOME / "Downloads"
            mounts.mount.side_effect = [b"42", b"43"]
            with self.assertRaisesRegex(ValueError, "ordinary home mount"):
                scope("alex", HOME)

    def test_launch(self):
        python = SimpleNamespace(flags=SimpleNamespace(isolated=True, no_site=True),
                                 implementation=SimpleNamespace(cache_tag="cpython-310"),
                                 executable="/usr/bin/python3", dont_write_bytecode=True, path=[])
        current = Mock(return_value="other (enforce)")
        with patch.dict(session, sys=python, __file__=session["HERE"], label=current,
                        account=lambda: ("alex", HOME), trusted=Mock(), scope=lambda *_: NAME), \
                patch.dict(os.environ, {"LD_PRELOAD": "ignored", "PYTHONPATH": "ignored"}, clear=True), \
                patch.object(Path, "read_text", return_value="Y") as enabled, patch("os.execve") as execute:
            with self.assertRaisesRegex(ValueError, "existing security profile"):
                launch(["python3"])
            current.return_value = "unconfined"
            enabled.return_value = "N"
            with self.assertRaisesRegex(ValueError, "disabled"):
                launch(["python3"])
            enabled.return_value = "Y"
            with self.assertRaisesRegex(ValueError, "absolute"):
                launch(["./python3"])
            execute.assert_not_called()
            launch(["/usr/bin/python3.10", "-IBS", "/session.py"])
            binary, args, env = execute.call_args.args
            self.assertEqual(binary, "/usr/bin/aa-exec")
            self.assertEqual(args[:8], [binary, "-i", "-p", NAME, "--", "/usr/bin/python3", "-IBS", "-c"])
            self.assertEqual(args[9:], [PYTHON, "-IBS", "/session.py"])
            self.assertEqual(env, dict(PATH=session["PATH"], HOME=str(HOME), USER="alex", LOGNAME="alex"))

    def test_confirm(self):
        current = Mock()
        with patch.dict(session, label=current, account=lambda: ("alex", HOME)), patch("os.execve") as execute:
            for value in ("unconfined", NAME + " (complain)", "hearthav-session-bob (enforce)"):
                current.return_value = value
                with self.assertRaises(SystemExit):
                    session["confirm"](["/usr/bin/python3"])
            current.return_value = NAME + " (enforce)"
            with self.assertRaises(SystemExit):
                session["confirm"](["python3"])
            execute.assert_not_called()
            session["confirm"](["/usr/bin/python3", "-IBS", "/session.py"])
            self.assertEqual(execute.call_args.args[:2], (PYTHON, [PYTHON, "-IBS", "/session.py"]))


if __name__ == "__main__":
    unittest.main()
