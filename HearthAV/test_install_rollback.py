# SPDX-License-Identifier: GPL-2.0-only
"""Failure injection for the source installer. No system services or real packages."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import setup_rollback as rollback

ROOT = Path(__file__).resolve().parent
SCRIPT = (ROOT.parent / "install-hearthav.sh").read_text(encoding="utf-8")


class Services(unittest.TestCase):
    def test_failed_stop_does_not_skip_other_restores(self):
        before = {"docker.service": [False, False, False], "docker.socket": [True, True, False],
                  rollback.fresh.UPDATER: [True, False, True], rollback.fresh.TIMER: [False, True, False]}
        after = {"docker.service": [True, True, False], "docker.socket": [True, True, False],
                 rollback.fresh.UPDATER: [True, True, False], rollback.fresh.TIMER: [False, False, False]}
        operations, warnings = [], []

        def systemctl(args, **kwargs):
            self.assertEqual(args[:2], ["approval", rollback.fresh.SYSTEMCTL])
            operations.append(args[2:])
            if len(operations) == 1:
                raise subprocess.TimeoutExpired("systemctl", 1)

        with patch.object(rollback, "services", return_value=after), patch.object(subprocess, "run", systemctl):
            rollback.restore_services(before, ["approval"], warnings.append)
        self.assertEqual(operations, [
            ["stop", "docker.service"], ["disable", "docker.service"],
            ["stop", rollback.fresh.UPDATER], ["disable", rollback.fresh.UPDATER],
            ["enable", "--runtime", rollback.fresh.UPDATER], ["start", rollback.fresh.TIMER],
        ])
        self.assertEqual(len(warnings), 1)
        self.assertIn("stop docker.service", warnings[0])

    def test_uncertain_service_state_does_not_trigger_mutation(self):
        warnings = []
        with patch.object(rollback.fresh, "read_units", side_effect=ValueError("missing systemd")), \
                patch.object(subprocess, "run") as command:
            rollback.restore_services({rollback.fresh.UPDATER: [True, False, False]}, [], warnings.append)
        command.assert_not_called()
        self.assertIn("missing systemd", warnings[0])

    def test_missing_freshclam_state_does_not_prevent_docker_restore(self):
        warnings = []
        docker = {"docker.service": rollback.fresh.Unit(False, True)}
        with patch.object(rollback.fresh, "read_units", side_effect=ValueError("unknown timer")), \
                patch.object(rollback.fresh, "_query_units", return_value=(docker, {})), \
                patch.object(subprocess, "run") as command:
            rollback.restore_services({"docker.service": [False, False, False]}, [], warnings.append)
        self.assertIn("unknown timer", warnings[0])
        self.assertEqual(command.call_args.args[0], [rollback.fresh.SYSTEMCTL, "stop", "docker.service"])


class Companions(unittest.TestCase):
    def setUp(self):
        self.states = {}
        self.calls = []
        self.warnings = []
        self.changes = rollback.Companions()

        def reply(args, **kwargs):
            name = args[-1]
            if args[0] == "/usr/bin/dpkg-deb":
                return subprocess.CompletedProcess(args, 0, name + "\t1.0", "")
            if args[0] == "/usr/bin/dpkg-query":
                if name in self.states:
                    return subprocess.CompletedProcess(args, 0, self.states[name] + "\tamd64", "")
                return subprocess.CompletedProcess(args, 1, "", "dpkg-query: no packages found matching " + name)
            self.calls.append(args)

        mock = patch.object(subprocess, "run", side_effect=reply)
        self.addCleanup(mock.stop)
        mock.start()

    def test_partial_install_after_retry_removes_only_new_companions_in_dependency_order(self):
        self.changes.prepare(["hearthav-offline", "hearthav-rescue"])
        self.states["hearthav-offline"] = "installed\t1.0"
        self.changes.prepare(["hearthav-offline", "hearthav-rescue"])
        self.states["hearthav-rescue"] = "unpacked\t1.0"
        self.changes.restore(["approval"], self.warnings.append)
        self.assertEqual(self.calls, [
            ["approval", "/usr/bin/dpkg", "--remove", "hearthav-rescue"],
            ["approval", "/usr/bin/dpkg", "--remove", "hearthav-offline"],
        ])
        self.assertFalse(self.warnings)

    def test_never_remove_preexisting_or_unexpected_version(self):
        self.states["hearthav-offline"] = "installed\t0.9"
        self.changes.prepare(["hearthav-offline", "hearthav-rescue"])
        self.states.update({"hearthav-offline": "installed\t1.0", "hearthav-rescue": "installed\t2.0"})
        self.changes.restore(["approval"], self.warnings.append)
        self.assertFalse(self.calls)
        self.assertEqual(len(self.warnings), 2)

    def test_failed_database_read_is_not_absence(self):
        with patch.object(rollback, "_query", return_value=subprocess.CompletedProcess([], 1, "", "database locked")):
            with self.assertRaises(ValueError):
                rollback._installed("hearthav-rescue")


class SourceInstaller(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.env = {"HOME": temp.name, "PATH": "/usr/bin:/bin"}
        # Run the actual trap and step runner without executing any host probes.
        self.body = """set -euo pipefail
warn() { echo "$*" >&2; }
""" + SCRIPT[SCRIPT.index('WORK_DIR=""'):SCRIPT.index('# ── Detect Linux distribution')] + """
cd "$HOME"
WORK_DIR="$HOME/work"
BUILD_WORK_DIR="$HOME/build"
mkdir work build Downloads
LOG_FILE="$HOME/test.log"
PY_BIN=mock_python
HEARTH_DIR="$HOME"
mock_python() { cat > "$HOME/restore"; return 7; }
INSTALL_STARTED=1
SERVICE_SNAPSHOT='{"saved":true}'
DOWNLOADS_CREATED=$(stat -c '%d:%i' -- "$HOME/Downloads")
"""

    def shell(self, script):
        return subprocess.run(["/bin/bash", "-c", self.body + script], env=self.env, text=True,
                              capture_output=True, timeout=10)

    def test_preserves_failure_status_and_continues_if_rollback_fails(self):
        proc = self.shell('run_install_step /bin/bash -c "exit 42"')
        self.assertEqual(proc.returncode, 42, proc.stderr)
        self.assertEqual(json.loads((self.home / "restore").read_text()), {"saved": True})
        self.assertIn("Could not restore", proc.stderr)
        self.assertFalse(any((self.home / name).exists() for name in ("Downloads", "work", "build")))

    def test_nonempty_or_replaced_downloads_is_preserved(self):
        proc = self.shell('echo user > Downloads/file; exit 1')
        self.assertEqual(proc.returncode, 1)
        self.assertEqual((self.home / "Downloads/file").read_text(), "user\n")
        (self.home / "Downloads").rename(self.home / "old")
        proc = self.shell('mv Downloads moved; mkdir Downloads; exit 1')
        self.assertEqual(proc.returncode, 1)
        self.assertTrue((self.home / "Downloads").is_dir())

    def test_commit_does_not_undo_healthy_install_on_late_failure(self):
        proc = self.shell('INSTALL_COMMITTED=1; exit 3')
        self.assertEqual(proc.returncode, 3)
        self.assertFalse((self.home / "restore").exists())
        self.assertTrue((self.home / "Downloads").is_dir())

    def test_build_failure_cleans_only_new_empty_caches(self):
        functions = (SCRIPT[SCRIPT.index("make_private_build_workdir() {"):SCRIPT.index("check_free_space_mib() {")]
                     + SCRIPT[SCRIPT.index("ensure_private_cache_dir() {"):SCRIPT.index("verify_companion_deb() {")])
        script = functions + """
CACHE_DIR="$HOME/.cache/hearthav-installer"
fail() { exit 2; }
rmdir "$BUILD_WORK_DIR"  # replace the fixture with the real staging location
ensure_private_cache_dir && exit 3
make_private_build_workdir
[[ $(stat -c '%a' "$BUILD_WORK_DIR") == 700 ]] || exit 4
exit 42
"""
        cache = self.home / ".cache/hearthav-installer"
        self.assertEqual(self.shell(script).returncode, 42)
        self.assertFalse(cache.exists())
        cache.mkdir()
        cache.chmod(0o755)
        (cache / "previous").write_bytes(b"keep")
        self.assertEqual(self.shell(script).returncode, 42)
        self.assertEqual(cache.stat().st_mode & 0o777, 0o755)
        self.assertEqual(list(cache.iterdir()), [cache / "previous"])

    def test_shell_signal_waits_for_nested_cleanup_before_removing_workspace(self):
        # Exercise bash -> real TUI -> simulated setup with a slow cleanup.
        state = {"steps": [{"title": "Setup"}], "log_path": str(self.home / "step.log")}
        (self.home / "step.json").write_text(json.dumps(state))
        (self.home / "child.py").write_text("""
from pathlib import Path
import signal, time
def cleanup(*_):
    time.sleep(2.2)
    assert Path("work").is_dir()
    Path("rolled-back").touch()
    print("Restored previous version")
    raise SystemExit(130)
signal.signal(signal.SIGTERM, cleanup)
Path("ready").touch()
time.sleep(20)
""")
        script = self.body + 'run_install_step "$1" -IB "$2" run --state step.json --step 0 -- "$1" -IB child.py'
        with subprocess.Popen(["/bin/bash", "-c", script, "_", sys.executable, ROOT / "installer_tui.py"],
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            deadline = time.monotonic() + 5
            while not (self.home / "ready").exists() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.025)
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 143, (out, err))
        self.assertTrue((self.home / "rolled-back").exists(), (out, err))
        self.assertIn("Restored previous version", (self.home / "step.log").read_text())
        self.assertFalse((self.home / "work").exists())

    def test_no_publication_before_bundle_verification(self):
        install = SCRIPT[SCRIPT.index('SETUP_ENV=('):]
        commit = install.index("INSTALL_COMMITTED=1")
        self.assertLess(install.index('HEARTH_NONINTERACTIVE_SUDO=1'), commit)
        for action in ("cache_rescue", "cache_bundle", "clear_post_reboot_helper",
                       "enable_bpf_lsm_boot", "schedule_post_reboot_hearthwall"):
            self.assertGreater(install.index(action), commit)
        self.assertNotIn("rustup default stable", SCRIPT)
        self.assertNotIn("--allow-warn", SCRIPT[SCRIPT.index('CORE_BUILT=0'):])


if __name__ == "__main__":
    unittest.main()
