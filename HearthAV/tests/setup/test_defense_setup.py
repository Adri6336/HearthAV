# SPDX-License-Identifier: GPL-2.0-only
"""Offline upgrade, rollback, setup choices and coverage checks."""
from contextlib import contextmanager
from io import BytesIO, StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import core_alerts
import guard
import setup_core as core
import setup_desktop as setup

PACKAGE_INDEX = b"ownership-v1 dpkg\n1 2 3 4 /usr/bin/example\n"


@contextmanager
def installation(legacy=False):
    # Model a complete, root-owned hierarchy without touching system paths.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        binary, config, system = [root/name for name in ("bin", "config", "system")]
        for directory in (binary, config, system):
            directory.mkdir(mode=0o755)
        programs = tuple(binary/path.name for path in core.PROGRAMS)
        files = (*programs, system/core.SERVICE, system/"hearth-recovery.service", system/core.GATE, system/"users")
        settings = tuple(config/path.name for path in core.SETTINGS)
        receipt = config/"desktop.json"
        new = {p: ("test "+p.name).encode() for p in files}
        pins = tuple((len(value), core.digest(value)) for value in new.values())
        lstat = Path.lstat
        fstat = os.fstat

        def owned(info):
            return SimpleNamespace(st_mode=info.st_mode & ~0o022, st_nlink=info.st_nlink,
                                   st_size=info.st_size, st_uid=0)

        user = SimpleNamespace(pw_uid=1000, pw_name="alex", pw_dir="/home/alex")
        with patch.multiple(core, BIN=binary, CONFIG=config, SYSTEM=system, RECEIPT=receipt, PROGRAMS=programs,
                            FILES=files, SETTINGS=settings, USERS=files[-1], STATE=root/"state", PINS=pins), \
                patch.object(Path, "lstat", lambda path: owned(lstat(path))), \
                patch.object(core.os, "fstat", lambda fd: owned(fstat(fd))), \
                patch.object(core.pwd, "getpwuid", return_value=user), \
                patch.object(core.pwd, "getpwnam", side_effect=KeyError), \
                patch.object(core, "build_package_index", return_value=PACKAGE_INDEX), \
                patch.object(core, "command"), patch.object(core, "firewall_handle", return_value=None), \
                patch.object(core.sys, "stdin", SimpleNamespace(buffer=BytesIO(b"".join(new.values())))), \
                patch.object(core, "system", return_value=Mock(returncode=0)) as systemctl:
            previous = {p: ("old "+p.name).encode() for p in (*files, *settings)
                        if not legacy or p not in (system/core.GATE, config/"wall", config/"gate")}
            if not legacy:
                previous.update(core.defense_settings(1000, "shadow", "enforce"))
            previous[receipt] = core.receipt(previous, 1000, tuple(previous))
            for p, value in previous.items():
                p.write_bytes(value)
            yield previous, systemctl


def _run_private_helper(action, outcome):
    """Exercise the actual pipe and signal protocol with a private fake system."""
    pipe = sys.stdin
    with installation(legacy=True) as (previous, ctl), patch.object(core.sys, "stdin", pipe), \
            patch.object(Path, "read_text", return_value="landlock,bpf"):
        core._serve(action, 1000, "shadow", "enforce")
        current = core.inventory(1000)
        if outcome == "abort":
            if current != previous or call("start", core.SERVICE) not in ctl.call_args_list:
                raise AssertionError("Old core files and service were not restored")
        elif action == "remove":
            if current:
                raise AssertionError("Core removal was not committed")
        elif not current or current == previous or call("start", core.GATE) not in ctl.call_args_list:
            raise AssertionError("Core update was not activated")


class CoreTransaction(unittest.TestCase):
    def test_program_load_error_survives_long_verifier_trace_without_leaking_log_text(self):
        state = b"InvocationID=" + b"ab"*16 + b"\nResult=exit-code\nExecMainStatus=1\n"
        for program, code in (("on_open", "E2BIG"), ("on_open", "7"), ("private_name", "PRIVATE")):
            def query(argv, **kwargs):
                if argv[0] == "/usr/bin/systemctl":
                    return state
                self.assertEqual(argv[0], "/usr/bin/journalctl")
                grep = re.compile(next(arg.removeprefix("--grep=") for arg in argv if arg.startswith("--grep=")))
                limit = int(next(arg.split("=")[1] for arg in argv if arg.startswith("--lines=")))
                self.assertIn("--reverse", argv)
                self.assertLessEqual(limit, 48)
                journal = [f"libbpf: prog '{program}': BPF program load failed: -{code}"]
                journal.extend(["verifier trace /home/private"]*5000)
                matches = [json.dumps({"MESSAGE": line}) for line in reversed(journal) if grep.search(line)]
                return "\n".join(matches[:limit]).encode()

            failure = subprocess.CalledProcessError(1, ["systemctl", "start", core.SERVICE])
            with self.subTest(code=code), patch.object(core, "system", side_effect=failure), \
                    patch.object(subprocess, "check_output", side_effect=query), \
                    patch.object(sys, "stderr", new_callable=StringIO) as errors:
                with self.assertRaises(subprocess.CalledProcessError):
                    core._start_service(core.SERVICE)
                output = errors.getvalue()
                self.assertTrue(output.startswith("Error: hearthd.service failed to start"))
                self.assertNotIn("private", output.lower())
                if program == "on_open":
                    self.assertIn("program=on_open, E2BIG, BPF program exceeds the kernel size "
                                  "or verifier complexity limit", output)
                else:
                    self.assertIn("BPF program load failed", output)
                    self.assertNotIn("program=", output)

    def test_start_failure_reports_only_safe_invocation_details_before_rollback(self):
        invocation = "f3"*16
        state = f"InvocationID={invocation}\nResult=exit-code\nExecMainStatus=1\n"
        journal = "\n".join(json.dumps({"MESSAGE": message}) for message in [
            "libbpf: prog 'private': BPF program load failed: Permission denied",
            "BPF program is too large. Processed 1000001 insn",
            "Error: Os { code: 13, message: '/home/private/key' }\n\x1b[31m",
            None, [65, 66],
        ])
        failure = subprocess.CalledProcessError(1, ["systemctl", "start", core.SERVICE])
        with installation(legacy=True) as (previous, ctl), \
                patch.object(Path, "read_text", return_value="landlock,bpf"), \
                patch.object(subprocess, "check_output", side_effect=[state.encode(), journal.encode()]) as probe, \
                patch.object(sys, "stderr", new_callable=StringIO) as errors:
            core.sys.stdin.buffer = BytesIO(core.sys.stdin.buffer.getvalue() + b"P")

            def system(*args, **kw):
                if args == ("start", core.SERVICE) and not probe.called:
                    raise failure
                if args == ("disable", "--now", core.SERVICE) and kw.get("check") is False:
                    self.assertEqual(probe.call_count, 2)
                    self.assertIn("Error: hearthd.service", errors.getvalue())
                return Mock(returncode=0)

            ctl.side_effect = system
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                core.change("install", 1000, "shadow", "enforce", control=Mock())
            self.assertIs(caught.exception, failure)
            self.assertEqual(core.inventory(1000), previous)
            self.assertIn(call("disable", "--now", core.SERVICE, check=False), ctl.call_args_list)
            show, journalctl = probe.call_args_list
            self.assertEqual(show.args[0][:2], ("/usr/bin/systemctl", "show"))
            self.assertIn(core.SERVICE, show.args[0])
            self.assertIn("_SYSTEMD_UNIT=hearthd.service", journalctl.args[0])
            self.assertIn("_SYSTEMD_INVOCATION_ID=" + invocation, journalctl.args[0])
            for request in (show, journalctl):
                self.assertLess(request.kwargs["timeout"], 1)
                self.assertEqual(request.kwargs["stderr"], subprocess.DEVNULL)
            self.assertEqual(errors.getvalue(), "Error: hearthd.service failed to start "
                             "(Result=exit-code, ExecMainStatus=1, BPF program is too large, EACCES). "
                             "Inspect locally with sudo journalctl -b -u hearthd.service -n 50 --no-pager\n")

        # Also recognize BPF LSM hook probe failure safely without echoing raw paths.
        probe_journal = json.dumps({"MESSAGE": 'Error: Custom { kind: InvalidInput, error: "open, mmap and socket hooks not all observed" }'})
        with patch.object(subprocess, "check_output", side_effect=[state.encode(), probe_journal.encode()]):
            self.assertEqual(
                list(core._startup_details(core.SERVICE)),
                ["Result=exit-code", "ExecMainStatus=1", "open, mmap and socket hooks not all observed"],
            )

    def test_start_diagnostics_are_optional_and_never_read_unscoped_logs(self):
        state = b"InvocationID=" + b"ab"*16 + b"\nResult=signal\nExecMainStatus=9\n"
        for replies in ([FileNotFoundError()], [subprocess.TimeoutExpired("show", 2)],
                        [b"InvocationID=--private\nResult=private\nExecMainStatus=9-private"],
                        [b"InvocationID=" + b"0"*32], [state, FileNotFoundError()],
                        [state, subprocess.TimeoutExpired("journalctl", 2)], [state, b"malformed\n[]\n"]):
            failure = subprocess.CalledProcessError(3, ["systemctl", "is-active", core.GATE])
            with self.subTest(replies=replies), patch.object(core, "system", side_effect=[None, failure]), \
                    patch.object(subprocess, "check_output", side_effect=replies) as probe, \
                    patch.object(sys, "stderr", new_callable=StringIO) as errors:
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    core.activate(False, False, gate_active=True)
                self.assertIs(caught.exception, failure)
                self.assertEqual(probe.call_count, len(replies))
                output = errors.getvalue()
                self.assertTrue(output.startswith("Error: hearth-gate.service failed to start"))
                self.assertIn("journalctl -b -u hearth-gate.service", output)
                self.assertNotIn("private", output)
                self.assertEqual("Result=signal, ExecMainStatus=9" in output, len(replies) == 2)

    def test_desktop_can_commit_or_disconnect_before_and_after_activation(self):
        cases = (("install", "abort", False), ("install", "abort", True),
                 ("install", "commit", True), ("remove", "abort", False), ("remove", "commit", False))
        for action, outcome, start in cases:
            with self.subTest(action=action, outcome=outcome, start=start):
                tx = self._begin(action, outcome)
                if start:
                    tx.start()
                if outcome == "commit":
                    tx.commit()
                else:
                    tx.rollback()
                tx.rollback()  # Duplicate cleanup must not perform another change.

    def _begin(self, action, outcome):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/"payload"
            with installation():
                source.write_bytes(core.sys.stdin.buffer.getvalue() if action == "install" else b"")
            args = [sys.executable, "-IBS", "-c",
                    "import sys\nsys.path.insert(0, sys.argv[1])\n"
                    "from test_defense_setup import _run_private_helper\n"
                    "_run_private_helper(sys.argv[2], sys.argv[3])",
                    str(Path(__file__).resolve().parent), action, outcome]
            tx = core.begin_transaction(args, source)
            self.addCleanup(tx.rollback)
            return tx

    def test_signal_during_desktop_work_restores_the_previous_core(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(sig=sig):
                tx = self._begin("install", "abort")
                tx.start()
                tx.proc.send_signal(sig)
                self.assertEqual(tx.proc.wait(timeout=10), 0)
                tx.rollback()

    def test_invalid_decision_or_failed_gate_restores_legacy_files_and_stops_gate(self):
        for fail_activation in (False, True):
            with self.subTest(activation=fail_activation), installation(legacy=True) as (previous, ctl), \
                    patch.object(Path, "read_text", return_value="landlock,bpf"):
                core.sys.stdin.buffer = BytesIO(core.sys.stdin.buffer.getvalue() + b"P")
                control = Mock()
                if fail_activation:
                    def system(*args, **kw):
                        if args == ("is-active", "--quiet", core.GATE):
                            raise OSError("Gate failed")
                        return Mock(returncode=0)
                    ctl.side_effect = system
                else:
                    control.decision.side_effect = ValueError("Invalid decision")
                with self.assertRaisesRegex((OSError, ValueError), "Gate failed|Invalid decision"):
                    core.change("install", 1000, "shadow", "enforce", control=control)
                self.assertEqual(core.inventory(1000), previous)
                self.assertIn(call("stop", core.GATE, check=False), ctl.call_args_list)

    def test_fresh_abort_after_activation_removes_files_and_verified_firewall(self):
        with installation() as (previous, ctl), patch.object(Path, "read_text", return_value="landlock,bpf"), \
                patch.object(core, "_nft_path", return_value="/usr/sbin/nft"):
            core.change("remove", 1000)
            ctl.reset_mock()
            core.sys.stdin.buffer = BytesIO(core.sys.stdin.buffer.getvalue() + b"P")
            control = Mock()
            control.decision.side_effect = [None, core._Aborted()]
            core.firewall_handle.side_effect = [None, "17"]
            exists = os.path.lexists
            with patch.object(os.path, "lexists", side_effect=lambda p: Path(p).is_relative_to(core.BIN.parent)
                              and exists(p)), self.assertRaises(core._Aborted):
                core.change("install", 1000, "shadow", "enforce", control=control)
            self.assertFalse(core.CONFIG.exists() or core.BIN.exists() or any(p.exists() for p in previous))
            self.assertIn(call("stop", core.GATE, check=False), ctl.call_args_list)
            self.assertIn(call("/usr/sbin/nft", "delete", "table", "inet", "handle", "17"),
                          core.command.call_args_list)

    def test_modified_backup_is_never_promoted_to_system_files(self):
        with installation() as (previous, ctl), patch.object(Path, "read_text", return_value="landlock,bpf"):
            core.sys.stdin.buffer = BytesIO(core.sys.stdin.buffer.getvalue() + b"P")
            def edit(*_):
                backup = next(core.BIN.glob(".hearthav-*"))
                backup.write_bytes(b"foreign binary")
                raise core._Aborted
            with self.assertRaises(core._Conflict):
                core.change("install", 1000, control=Mock(decision=edit))
            self.assertTrue(all(p.read_bytes() == ("test " + p.name).encode() for p in core.PROGRAMS))
            self.assertNotIn(call("start", core.SERVICE), ctl.call_args_list)

    def test_prior_gate_and_daemon_states_are_independent(self):
        for active, gate in ((False, False), (False, True), (True, False), (True, True)):
            with self.subTest(active=active, gate=gate), installation() as (previous, ctl):
                core.sys.stdin.buffer = BytesIO(b"P")
                def state(*args, **kwargs):
                    if args[:2] == ("is-active", "--quiet") and kwargs.get("check") is False:
                        return Mock(returncode=0 if {core.SERVICE: active, core.GATE: gate}[args[-1]] else 3)
                    return Mock(returncode=0)
                ctl.side_effect = state
                control = Mock()
                control.decision.side_effect = core._Aborted
                with self.assertRaises(core._Aborted):
                    core.change("remove", 1000, control=control)
                self.assertEqual(core.inventory(1000), previous)
                self.assertEqual(call("start", core.SERVICE) in ctl.call_args_list, active)
                self.assertEqual(call("start", core.GATE) in ctl.call_args_list, gate)
                if active and not gate:
                    self.assertEqual(ctl.call_args_list[-1], call("stop", core.GATE))

    def test_gate_stop_failure_is_reported_after_other_restorations(self):
        with installation(legacy=True) as (previous, ctl), patch.object(
                Path, "read_text", return_value="landlock,bpf"):
            core.sys.stdin.buffer = BytesIO(core.sys.stdin.buffer.getvalue() + b"P")
            control = Mock()
            control.decision.side_effect = [None, core._Aborted()]
            ctl.side_effect = lambda *args, **kw: Mock(returncode=int(args == ("stop", core.GATE)))
            with self.assertRaisesRegex(core._RollbackError, "hearth-gate"):
                core.change("install", 1000, "shadow", "enforce", control=control)
            self.assertEqual(core.inventory(1000), previous)
            self.assertIn(call("start", core.SERVICE), ctl.call_args_list)

    def test_concurrent_admin_changes_are_never_restored_over(self):
        for action in ("remove", "install"):
            with self.subTest(action=action), installation() as (previous, ctl), \
                    patch.object(Path, "read_text", return_value="landlock,bpf"):
                data = core.sys.stdin.buffer.getvalue() if action == "install" else b""
                core.sys.stdin.buffer = BytesIO(data + b"P")
                def edit(*_):
                    core.PROGRAMS[0].write_bytes(b"independent change")
                    raise core._Aborted
                with self.assertRaises(core._Conflict):
                    core.change(action, 1000, control=Mock(decision=edit))
                self.assertEqual(core.PROGRAMS[0].read_bytes(), b"independent change")
                self.assertNotIn(call("start", core.SERVICE), ctl.call_args_list)


class Upgrade(unittest.TestCase):
    def test_wall_preview_reads_kernel_without_assuming_unreadable_means_off(self):
        for config, modes, warn in ((["landlock,bpf", FileNotFoundError()], core.WALL_MODES, False),
                                    (["landlock,apparmor"], ("off",), True),
                                    (["landlock,bpf", "1"], ("off", "shadow"), True),
                                    ([PermissionError(), FileNotFoundError()], core.WALL_MODES, True)):
            with self.subTest(config=config), patch.object(Path, "read_text", side_effect=config):
                allowed, note = setup.wall_options()
                self.assertEqual(allowed, modes)
                self.assertEqual(bool(note), warn)

    def test_installation_pins_both_accounts_the_unit_and_per_account_policy(self):
        self.assertEqual(core.FILES[-1], core.USERS)
        self.assertIn(core.SYSTEM/core.GATE, core.FILES)
        self.assertIn(guard.GATE_UNIT, guard.UNIFIED_FILES)
        system = Path(__file__).resolve().parents[2]/"core/system"
        config = (system/"hearthd.conf").read_text()
        self.assertEqual(config.count("u hearth-gate "), 1)
        self.assertIn("User=hearth-gate\n", (system/core.GATE).read_text())
        self.assertIn("ConditionFileNotEmpty=/etc/hearthd/gate", (system/core.GATE).read_text())
        self.assertIn(core.GATE, (system/core.SERVICE).read_text())

    def test_legacy_upgrade_uses_complete_previous_inventory_and_enables_selected_checks(self):
        with installation(legacy=True) as (old, ctl):
            self.assertEqual(core.inventory(1000), old)
            self.assertEqual(core.defense_modes(1000), ("off", "off"))
            with patch.object(Path, "read_text", return_value="landlock,bpf"):
                core.change("install", 1000, "shadow", "enforce")
            self.assertEqual(core.defense_modes(1000), ("shadow", "enforce"))
            current = core.inventory(1000)
            self.assertEqual(current[core.CONFIG/"gate"], b"1000 enforce /home/alex/Downloads\n")
            self.assertIn(call("start", core.GATE), ctl.call_args_list)
            self.assertEqual(set(current), {*old, core.SYSTEM/core.GATE, core.CONFIG/"gate",
                                            core.CONFIG/"wall", core.package_index_path()})
            self.assertEqual(current[core.package_index_path()], PACKAGE_INDEX)
            (core.CONFIG/"wall").write_bytes(b"autonomous\n")
            with self.assertRaisesRegex(ValueError, "changed"):
                core.inventory(1000)

    def test_upgrade_never_claims_a_new_component_owned_by_someone_else(self):
        with installation(legacy=True):
            for path in (core.SYSTEM/core.GATE, core.CONFIG/"gate", core.CONFIG/"wall"):
                path.write_bytes(b"existing")
                with self.assertRaises(ValueError):
                    core.inventory(1000)
                self.assertEqual(path.read_bytes(), b"existing")
                path.unlink()

    def test_activation_error_restores_baseline_without_new_files(self):
        with installation(legacy=True) as (old, ctl):
            def fail_gate(*args, **kw):
                if args == ("start", core.GATE):
                    raise OSError("unavailable scanner")
                return Mock(returncode=0)
            ctl.side_effect = fail_gate
            with patch.object(Path, "read_text", return_value="landlock,bpf"), self.assertRaisesRegex(
                    OSError, "unavailable scanner"):
                core.change("install", 1000, "shadow", "enforce")
            self.assertEqual(core.inventory(1000), old)
            self.assertFalse((core.SYSTEM/core.GATE).exists())
            self.assertFalse(core.package_index_path().exists())
            self.assertEqual(core.defense_modes(1000), ("off", "off"))

    def test_off_and_removal_do_not_leave_marks_configured(self):
        with installation() as (old, ctl):
            self.assertEqual(core.inventory(1000), old)
            with patch.object(Path, "read_text", return_value="landlock,bpf"):
                core.change("install", 1000)
            self.assertEqual((core.CONFIG/"gate").read_bytes(), b"")
            self.assertEqual(core.defense_modes(1000), ("off", "off"))
            self.assertNotIn(call("start", core.GATE), ctl.call_args_list)
            core.change("remove", 1000)
            self.assertIn(call("stop", core.GATE), ctl.call_args_list)
            self.assertFalse(any(p.exists() for p in old))

    def test_disputed_table_keeps_the_core_and_receipt_during_removal(self):
        with installation() as (old, ctl), patch.object(
                core, "firewall_handle", side_effect=ValueError("foreign table")) as verify:
            with self.assertRaisesRegex(ValueError, "foreign table"):
                core.change("remove", 1000)
            verify.assert_called_once_with(old)
            self.assertEqual(core.inventory(1000), old)
            self.assertNotIn("delete", [arg for request in core.command.call_args_list for arg in request.args])
            self.assertIn(call("start", core.SERVICE), ctl.call_args_list)
            self.assertIn(call("start", core.GATE), ctl.call_args_list)

    def test_invalid_or_unavailable_mode_never_stops_a_working_install(self):
        for wall, gate in (("strict", "off"), ("shadow", "allow"), ("shadow", "off")):
            with installation() as (old, ctl):
                with patch.object(Path, "read_text", return_value="landlock"), self.assertRaises(ValueError):
                    core.change("install", 1000, wall, gate)
                self.assertEqual(core.inventory(1000), old)
                ctl.assert_not_called()
        with self.assertRaises(ValueError):
            core.defense_settings(0, "off", "enforce")

    def test_protection_choice_survives_update_and_reports_effective_mode(self):
        with installation(), patch.object(os, "getuid", return_value=1000), \
                patch.object(setup, "unit_path", return_value=Path("/test/absent-unit")), \
                patch.object(setup, "desktop_path", return_value=Path("/test/absent-icon")):
            opts = setup.current_options(True)
            self.assertEqual(opts, setup.Options(True, False, False, "shadow", "enforce"))
        state = dict(mode="lsm", partial=False, control=True,
                     wall=dict(configured=True, active=True, healthy=True, mode="shadow"),
                     gate=dict(configured=True, active=True, healthy=True, mode="enforce"))
        with patch.object(core_alerts, "current_status", return_value=state):
            message, warning = setup.completion(opts)
            self.assertFalse(warning)
            self.assertIn("HearthGate", message)
            opts.wall = "autonomous"
            message, warning = setup.completion(opts)
            self.assertTrue(warning)
            self.assertIn("observing only", message)
            state["gate"]["healthy"] = False
            self.assertIn("HearthGate could not confirm", setup.completion(opts)[0])

    @patch.object(core.subprocess, "check_output")
    def test_removal_uses_only_receipted_client_and_exact_verified_handle(self, check):
        previous = {core.SYSTEM/core.GATE: b"unit", Path("/usr/bin/hearth-ctl"): b"client"}
        check.return_value = b"17\n"
        self.assertEqual(core.firewall_handle(previous), "17")
        check.assert_called_once_with(["/usr/bin/hearth-ctl", "firewall-handle"], timeout=10)
        check.return_value = b"absent\n"
        self.assertIsNone(core.firewall_handle(previous))
        for reply in (b"", b"0\n", b"-1\n", b"01\n", b"2", b"3\n4\n", b"18446744073709551616\n"):
            check.return_value = reply
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                core.firewall_handle(previous)
        check.reset_mock()
        with self.assertRaises(ValueError):
            core.firewall_handle({core.SYSTEM/core.GATE: b"unit"})
        check.assert_not_called()
        check.return_value = b'{"nftables":[{"table":{"name":"avfw","family":"inet","handle":2}}]}'
        with self.assertRaises(ValueError):
            core.firewall_handle({Path("/usr/bin/hearth-ctl"): b"legacy"})
        check.assert_called_once_with(["/usr/sbin/nft", "-j", "-a", "list", "tables"], timeout=10)

    def test_missing_companion_rejected_for_a_current_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/guard.CORE_MANIFEST
            path.parent.mkdir(parents=True)
            path.write_text("".join(f"{'a'*64}  {name}\n" for name in sorted(guard.UNIFIED_FILES-{guard.GATE_UNIT})))
            path.chmod(0o644)
            self.assertIn("manifest_invalid", json.dumps(guard.verify_core(root, os.getuid())["failures"]))

    def test_guarded_core_remove_and_publish_disarm_before_unlinking_or_renaming(self):
        """Regression: remove() and publish() must not hit EPERM on BPF LSM protected_disk paths."""
        import errno as _errno

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "home"
            home.mkdir(mode=0o700)
            cfg = base / "etc-hearthd"
            cfg.mkdir(mode=0o755)
            (cfg / "kernel").write_bytes(b"guarded\n")
            app = home / ".local/share/hearthav-desktop"
            shortcut = app.parent / "applications/hearthav-desktop.desktop"
            unit = home / ".config/systemd/user" / setup.UNIT

            def seed_install():
                app.mkdir(parents=True, exist_ok=True)
                (app / setup.MARKER).write_text(setup.STAMP)
                (app / "hearthav").write_text("#!/bin/sh\n")
                shortcut.parent.mkdir(parents=True, exist_ok=True)
                shortcut.write_text(setup.shortcut(False))
                unit.parent.mkdir(parents=True, exist_ok=True)
                unit.write_text(setup.WATCH)

            guarded = {"armed": True}
            real_unlink = Path.unlink
            real_rename = Path.rename

            def guarded_unlink(self_path, *a, **kw):
                if guarded["armed"] and self_path == unit:
                    raise PermissionError(_errno.EPERM, "Operation not permitted", str(self_path))
                return real_unlink(self_path, *a, **kw)

            def guarded_rename(self_path, target):
                if guarded["armed"] and self_path == app:
                    raise PermissionError(_errno.EPERM, "Operation not permitted", str(self_path))
                return real_rename(self_path, target)

            guide = Mock(ui=None)
            guide.message.return_value = True
            before = setup.Options(unified=True, watch=True)

            with patch.dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / ".config")), \
                    patch.multiple(setup, APP=app, SHORTCUT=shortcut), \
                    patch.object(core, "CONFIG", cfg), \
                    patch.object(setup, "watch_state", return_value=(True, True)), \
                    patch.object(setup, "enable_watch"), \
                    patch.object(setup, "check_monitor_idle"), \
                    patch.object(setup, "run"), \
                    patch.object(Path, "unlink", new=guarded_unlink), \
                    patch.object(Path, "rename", new=guarded_rename), \
                    patch.dict(sys.modules, {"bash_inspector": Mock(), "bash_gnome": Mock(), "deception": Mock()}):
                # 1. remove() rollback while guard stays armed (admin_core cancelled) must restore without EPERM.
                seed_install()
                guarded["armed"] = True
                with patch.object(setup, "admin_core", side_effect=ValueError("cancelled")), \
                        self.assertRaisesRegex(ValueError, "cancelled"):
                    setup.remove(guide, before)
                self.assertTrue(unit.exists())
                self.assertTrue(app.exists())

                # 2. remove() succeeds: suspend_watch keeps unit until admin_core disarms guard, then unlinks it.
                def disarm_on_remove(g, enable, *a, **kw):
                    self.assertFalse(enable)
                    self.assertTrue(unit.exists(), "unit must stay on disk until hearthd stops")
                    guarded["armed"] = False

                with patch.object(setup, "admin_core", side_effect=disarm_on_remove):
                    setup.remove(guide, before)
                self.assertFalse(unit.exists())
                self.assertFalse(app.exists())

                # 3. publish() upgrade opens core_tx (disarming guard) BEFORE unlinking unit or renaming APP.
                seed_install()
                guarded["armed"] = True
                work = base / "work"
                work.mkdir(mode=0o700)
                staged = work / "new"
                staged.mkdir()
                (staged / setup.MARKER).write_text(setup.STAMP)
                (staged / "hearthav").write_text("#!/bin/sh\n# v2\n")
                events = []

                class _FakeTx:
                    def start(self):
                        events.append("tx.start")
                        guarded["armed"] = True
                    def commit(self):
                        events.append("tx.commit")
                    def rollback(self):
                        events.append("tx.rollback")
                        guarded["armed"] = True

                def fake_begin(args, source_path):
                    events.append("tx.begin")
                    self.assertTrue(unit.exists())
                    self.assertTrue(app.exists())
                    guarded["armed"] = False
                    return _FakeTx()

                with patch.object(core, "begin_transaction", side_effect=fake_begin), \
                        patch.object(setup, "_wait_core_runtime"):
                    setup.publish(guide, work, staged, False, before, setup.Options(unified=True, watch=True))
                self.assertEqual(events, ["tx.begin", "tx.start", "tx.commit"])
                self.assertIn("# v2", (app / "hearthav").read_text())
                self.assertTrue(unit.exists())


if __name__ == "__main__":
    unittest.main()
