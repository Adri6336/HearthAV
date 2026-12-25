#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Offline native launcher checks. No installations, service changes or live scans."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
BUILD = HERE / "build-desk.sh"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
sys.dont_write_bytecode = True
_HEARTH = HERE.parent.parent
sys.path.insert(0, str(_HEARTH))
if (_HEARTH / "src").is_dir():
    for _sub in sorted((_HEARTH / "src").iterdir()):
        if _sub.is_dir():
            sys.path.insert(0, str(_sub))
import guard
import monitor
import notify
import scanner

# Only this temporary harness can run a fixture. Installed code has no test
# switch, configuration file, environment override or alternative entry point.
HARNESS = r'''
#define main installed_main
#include "desk.c"
#undef main
int main(int argc, char **argv) {
    struct invocation job;
    if (!select_route(argc, argv, &job) || !ordinary() || !environment(&job)) return 2;
    if (!strcmp(job.argv[0], MAIN)) job.argv[0] = FIXTURE "/cli.py";
    else if (!strcmp(job.argv[0], RESPONSE)) job.argv[0] = FIXTURE "/response.py";
    else return 3;
    return embedded(&job);
}
'''

PROBE = r'''
import json, os, pathlib, signal, sys
if sys.argv[1:] == ["gui"]:
    import gi
    gi.require_version("Gtk", "3.0")
for name in ("isolated", "ignore_environment", "no_user_site", "no_site",
             "dont_write_bytecode", "utf8_mode"):
    assert getattr(sys.flags, name) == 1, name
assert not sys.flags.inspect
assert "sitecustomize" not in sys.modules
assert "site" not in sys.modules
assert sys.executable == "/usr/bin/python3"
assert signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN
assert __file__ == sys.argv[0]
data = dict(args=sys.argv[1:], route=pathlib.Path(__file__).name,
            paths=sys.path, env=dict(os.environ), version=list(sys.version_info[:2]))
if sys.argv[1:] == ["--warm"]:
    data["wake"] = os.read(0, 1).decode()
print(json.dumps(data))
sys.exit(3 if sys.argv[1:] == ["alerts"] else 0)
'''


class Desk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.installed = cls.root / "hearth-desk"
        cls.fixture = cls.root / "fixture"
        subprocess.run([BUILD, cls.installed], env=ENV, check=True)
        (cls.root / "fixture.c").write_text(HARNESS)
        for name in ("cli.py", "response.py"):
            (cls.root / name).write_text(PROBE)
        for name in ("sitecustomize.py", "json.py", "gi.py"):
            (cls.root / name).write_text('raise RuntimeError("untrusted import")\n')

        def flags(*args):
            return subprocess.check_output(["/usr/bin/python3-config", *args], text=True, env=ENV).split()

        subprocess.run(["/usr/bin/cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                        "-I", HERE, f'-DFIXTURE="{cls.root}"', *flags("--includes"),
                        "fixture.c", "-o", cls.fixture, *flags("--embed", "--ldflags")],
                       cwd=cls.root, env=ENV, check=True)

    def run_fixture(self, *args, status=0, data=b"", **env):
        hostile = dict(PYTHONHOME=str(self.root), PYTHONPATH=str(self.root), PYTHONINSPECT="1",
                       PYTHONSTARTUP=str(self.root / "sitecustomize.py"), PYTHONUSERBASE=str(self.root),
                       GI_TYPELIB_PATH=str(self.root), GTK_MODULES="fixture", GIO_EXTRA_MODULES=str(self.root),
                       HOME=str(self.root), PATH=str(self.root))
        result = subprocess.run([self.fixture, *args], input=data, capture_output=True,
                                cwd=self.root, timeout=6, env=ENV | hostile | env)
        self.assertEqual(result.returncode, status, result.stderr)
        if status == 2:
            self.assertEqual(result.stdout, b"")
            return
        got = json.loads(result.stdout)
        version = ".".join(map(str, got["version"]))
        wanted = [f"/usr/lib/python{version}", f"/usr/lib/python{version}/lib-dynload"]
        if args == ("cli", "gui"):
            wanted.append("/usr/lib/python3/dist-packages")
        self.assertEqual(got["paths"], wanted)
        self.assertEqual(got["env"]["PATH"], ENV["PATH"])
        self.assertTrue(got["env"]["HOME"].startswith("/home/"))
        self.assertFalse(set(got["env"]).intersection(set(hostile) - {"HOME", "PATH"}))
        return got

    def test_invalid_routes_and_python_options(self):
        for args in ((), ("-c", "print(1)"), ("cli",), ("cli", "-c", "print(1)"),
                     ("cli", "-m", "json"), ("cli", "-"), ("cli", "file.py"),
                     ("respond", "file.py"), ("respond", "--warm", "extra"),
                     ("monitor", "--help")):
            with self.subTest(args=args):
                self.run_fixture(*args, status=2)

    def test_import_paths_and_literal_cli_arguments(self):
        literal = ["scan", "--", "-c", "print(1)", "Téléchargements"]
        output = self.run_fixture("cli", *literal)
        self.assertEqual(output["route"], "cli.py")
        self.assertEqual(output["args"], literal)
        self.assertEqual(self.run_fixture("cli", "--version")["args"], ["--version"])
        self.run_fixture("cli", "alerts", status=3)

    def test_response_and_private_pipe(self):
        output = self.run_fixture("respond", HEARTHAV_BOOT="1", NOTIFY_SOCKET="/run/systemd/notify")
        self.assertEqual(output["route"], "response.py")
        self.assertFalse(output["args"])
        self.assertNotIn("NOTIFY_SOCKET", output["env"])
        self.assertNotIn("HEARTHAV_BOOT", output["env"])
        warm = self.run_fixture("respond", "--warm", data=b"R")
        self.assertEqual((warm["args"], warm["wake"]), (["--warm"], "R"))

    def test_monitor_notify_endpoint(self):
        boot = dict(HEARTHAV_BOOT="1", NOTIFY_SOCKET="/run/systemd/notify")
        output = self.run_fixture("monitor", **boot)
        self.assertEqual(output["args"], ["monitor"])
        self.assertEqual(output["route"], "cli.py")
        self.assertTrue(boot.items() <= output["env"].items())
        self.run_fixture("monitor", HEARTHAV_BOOT="1", NOTIFY_SOCKET="/tmp/other", status=2)

    def test_system_gtk_bindings_without_importing_site(self):
        output = self.run_fixture("cli", "gui", DISPLAY=":1", WAYLAND_DISPLAY="wayland-0",
                                  DBUS_SESSION_BUS_ADDRESS="invalid")
        self.assertEqual(output["env"]["DISPLAY"], ":1")
        self.assertEqual(output["env"]["WAYLAND_DISPLAY"], "wayland-0")
        self.assertEqual(output["env"]["DBUS_SESSION_BUS_ADDRESS"], f"unix:path=/run/user/{os.getuid()}/bus")

    def test_uninstalled_copy_and_overwrite_refused(self):
        result = subprocess.run([self.installed, "cli", "--help"], cwd=self.root, env=ENV, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"refused", result.stderr)
        existing = self.root / "existing"
        existing.write_bytes(b"untouched")
        result = subprocess.run([BUILD, existing], env=ENV, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(existing.read_bytes(), b"untouched")


class ManagedDispatch(unittest.TestCase):
    def setUp(self):
        with patch.object(sys, "path", sys.path.copy()):
            self.entry = runpy.run_path(str(HERE.parent.parent / "hearthav"))["managed_entry"]
        for module, name, value in ((guard, "LSM", True), (scanner, "HERE", Path("/usr/lib/hearthav")),
                                   (notify, "MANAGED", True)):
            swap = patch.object(module, name, value)
            swap.start()
            self.addCleanup(swap.stop)
        self.assertEqual(guard.DESK, "/usr/lib/hearthav-lsm/hearth-desk")

    def test_cli_and_monitor_exec_fixed_binary_once(self):
        boot = {"HEARTHAV_BOOT": "1", "NOTIFY_SOCKET": "/run/systemd/notify"}
        with patch.dict(os.environ, dict(boot, DISPLAY=":1", PYTHONPATH="/untrusted"), clear=True), \
                patch.object(os, "execve") as launch, patch.object(os, "readlink") as identity, \
                patch.object(guard, "verify", return_value={"ok": True}):
            identity.return_value = "/usr/bin/python3.10"
            with patch.object(sys, "argv", ["hearthav", "monitor"]):
                self.entry()
                launch.assert_called_once_with(guard.DESK, [guard.DESK, "monitor"], boot)
            launch.reset_mock()
            with patch.object(sys, "argv", ["hearthav", "scan", "--", "-c"]):
                self.entry()
                launch.assert_called_once_with(guard.DESK, [guard.DESK, "cli", "scan", "--", "-c"],
                                               {"DISPLAY": ":1"})
            identity.return_value = guard.DESK
            launch.reset_mock()
            self.entry()
            launch.assert_not_called()

    def test_invalid_package_never_falls_back(self):
        with patch.object(os, "execve") as launch, patch.object(guard, "verify", return_value={"ok": False}):
            with self.assertRaises(RuntimeError):
                self.entry()
            launch.assert_not_called()
        with patch.object(monitor, "__file__", "/usr/lib/hearthav/monitor.py"), \
                patch.object(monitor.events, "prepare", side_effect=AssertionError("Touched user state")):
            with self.assertRaises(RuntimeError):
                monitor.serve()

    def test_warm_and_cold_jobs(self):
        with patch.object(subprocess, "Popen") as launch, patch.object(guard, "verify", return_value={"ok": True}):
            for warm in (False, True):
                notify.launch(warm=warm)
                args, opts = launch.call_args
                self.assertEqual(args[0], [guard.DESK, "respond"] + (["--warm"] if warm else []))
                for fd in ("stdin", "stdout"):
                    self.assertEqual(opts[fd], subprocess.PIPE if warm else subprocess.DEVNULL)
                self.assertTrue(opts["close_fds"])

    def test_only_the_literal_account_downloads_tree_is_covered(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(Path, "home", return_value=Path(folder)), \
                patch.object(monitor, "response_root") as root:
            path = Path(folder) / "Downloads"
            root.return_value = path
            self.assertFalse(monitor.literal_downloads())
            path.mkdir()
            self.assertTrue(monitor.literal_downloads())
            other = Path(folder) / "other"
            root.return_value = other
            self.assertFalse(monitor.literal_downloads())
            root.return_value = path
            path.rename(other)
            path.symlink_to(other)
            self.assertFalse(monitor.literal_downloads())

    def test_folder_outside_an_enabled_policy_prevents_dispatch(self):
        health = dict(healthy=True, checked_at=10, downloads_gate={"state": "active"})
        status = dict(pid=3, updated=10, audit={"valid": True}, engine="1.5.5", db_time=10)
        self.assertIn("unavailable", notify.issues(health, status | {"lsm_scope": True}, 10))
        status["phase"] = "Monitoring"
        for changed in (status, status | {"lsm_scope": False}):
            self.assertIn("outside", notify.issues(health, changed, 10))
        self.assertFalse(notify.issues(health, status | {"lsm_scope": True}, 10))
        self.assertFalse(notify.issues(health | {"downloads_gate": {"state": "off"}}, status, 10))

    def test_ordinary_build_and_source_stay_unchanged(self):
        for managed, lsm in ((True, False), (False, True)):
            root = Path("/usr/lib/hearthav") if managed else HERE.parent
            with patch.object(guard, "LSM", lsm), patch.object(scanner, "HERE", root), \
                    patch.object(notify, "MANAGED", managed), patch.object(os, "execve") as launch, \
                    patch.object(subprocess, "Popen") as process:
                self.entry()
                launch.assert_not_called()
                notify.launch()
                self.assertEqual(process.call_args.args[0], notify.RESPONDER)


if __name__ == "__main__":
    unittest.main()
