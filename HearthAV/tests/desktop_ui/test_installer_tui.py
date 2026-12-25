# SPDX-License-Identifier: GPL-2.0-only
"""Offline layout, diagnostics, and real terminal resize tests for the source installer."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import installer_tui as tui


def sample():
    return {
        "host": "主機\x1b[2J" * 40,
        "headline": "Installing HearthAV",
        "percent": 72,
        "options": [{"id": str(n), "label": f"Option {n} with a long description", "enabled": True}
                    for n in range(1, 12)],
        "steps": [{"title": f"Build {n}", "status": "running" if n == 5 else "ok"}
                  for n in range(1, 7)],
        "activity": ["noise", "other noise", "Compiling 工具\x1b[2J\t\x07" * 4],
        "log_path": "/home/example/.local/state/hearthav-desktop/install.log",
    }


class InstallerLayout(unittest.TestCase):
    def test_setup_chrome_stays_aligned_as_medallion_collapses(self):
        state = sample()
        state["version"] = "Release " + "界" * 80
        state["specs"] = [{"label": "OS", "value": "Pop!_OS 22.04 LTS"}]
        state["options"][0].update(id="unified", label="試e\u0301" * 14, help="Scanner only when off.")
        for width in (54, 63, 78, 79, 80, 100, 120, 172):
            for height in (14, 17, 18, 23, 38):
                for render, section in ((tui.render_menu, "/ OPTIONS"), (tui.render_dashboard, "/ PROGRESS")):
                    with self.subTest(width=width, height=height, view=section):
                        frame = render(state, width=width, height=height)
                        plain = [tui.ANSI_RE.sub("", row) for row in frame]
                        self.assertIn("HEARTHAV", plain[0])
                        self.assertIn("Setup", plain[1])
                        self.assertIn("Ar Lorg Dóchais", plain[2])
                        self.assertIn(section, "\n".join(plain))
                        self.assertEqual({tui._cells(row) for row in plain}, {min(width, 120)})
                        self.assertLessEqual(len(frame), height)
                        edges = [(row.index("│"), tui._cells(row[:row.rindex("│")]))
                                 for row in plain[4:] if row.count("│") == 2]
                        self.assertTrue(edges)
                        self.assertEqual(len(set(edges)), 1)
                        self.assertEqual(edges[0][0] > 1, width >= 79 and height >= 18)

    def test_feedback_does_not_create_an_unreachable_page(self):
        for message in ("", "Updated: 6:OFF"):
            rows = tui.render_menu(sample(), width=79, height=19, color=False, notice=message)
            self.assertNotIn("Pages", "".join(rows))
            self.assertIn("Option 11", "".join(rows))
            self.assertIn(message, "".join(rows))

    def test_progress_endpoints_and_result_log_path(self):
        for pct, filled in ((0, 0), (25, 5), (100, 20)):
            bar = tui._progress_bar(pct, 20, True, True)
            self.assertEqual(tui._length(bar), 20)
            self.assertIn(tui._bg(0xa84814) + " " * filled + tui.RESET, bar)
        state = sample()
        state["callout"] = {"title": "Step 5 stopped", "tone": "fail",
                            "lines": ["sudo: a password is required", "Full log: " + state["log_path"]]}
        rows = tui.render_dashboard(state, width=79, height=23)
        self.assertIn("/ ", tui.ANSI_RE.sub("", "".join(rows)))
        self.assertIn("ERROR", "".join(rows))
        self.assertIn(state["log_path"], rows[-1])

    def test_live_views_fit_without_trusting_ansi_or_counting_wide_glyphs_as_one(self):
        state = sample()
        sizes = [(1, 1), (15, 2), (21, 4), (38, 8), (56, 10), (79, 23), (96, 32), (120, 42)]
        for width, height in sizes:
            for render in (tui.render_dashboard, tui.render_menu):
                for color in (False, True):
                    with self.subTest(width=width, height=height, render=render.__name__, color=color):
                        rows = render(state, width=width, height=height, color=color)
                        self.assertLessEqual(len(rows), height)
                        for row in rows:
                            self.assertNotIn("\x1b[2J", row)
                            text = tui.ANSI_RE.sub("", row)
                            self.assertTrue(text.isprintable())
                            self.assertLessEqual(tui._cells(text), width)
                            if not color:
                                self.assertEqual(row, text)
        self.assertEqual(tui._cells("試e\u0301"), 3)
        compact = "\n".join(tui.render_dashboard(state, width=34, height=5, color=False))
        for part in ("72%", "Build 5", "Compiling", "install.log"):
            self.assertIn(part, compact)
        self.assertNotIn("hearthav@", compact)
        for render in (tui.render_dashboard, tui.render_menu):
            self.assertTrue("".join(render(state, color=False, unicode_blocks=False)).isascii())

    def test_short_menu_pages_reach_every_setting(self):
        state = sample()
        seen = set()
        for page in range(12):
            lines = tui.render_menu(state, width=38, height=8, color=False, page=page)
            self.assertLessEqual(len(lines), 8)
            self.assertIn("Pages", lines[0])
            self.assertIn("Enter=Install", " ".join(lines))
            self.assertIn("Q Quit", " ".join(lines))
            seen.update(int(line[:2]) for line in lines if "[x]" in line)
        self.assertEqual(seen, set(range(1, 12)))

    def test_final_callout_wraps_including_long_log_path_and_warning(self):
        state = sample()
        state["callout"] = {"title": "Reboot for HearthWall", "lines": [state["log_path"], "Sign out and back in."]}
        state["setup_warning"] = "Check monitoring before relying on protection."
        rows = tui.render_dashboard(state, width=24, height=6, color=False)
        self.assertTrue(all(len(row) <= 24 for row in rows))
        self.assertIn(state["log_path"], "".join(rows))
        self.assertIn("Sign out and back in.", rows)
        self.assertIn("WARNING: Check monitoring before relying on protection.", " ".join(rows))

    def test_very_short_terminal_keeps_failure_and_cause_in_last_rows(self):
        state = sample()
        state["callout"] = {"title": "Step 5 stopped", "tone": "fail",
                            "lines": ["E: Failed to fetch a package", "Check the package manager.", state["log_path"]]}
        rows = tui.render_dashboard(state, width=30, height=4, color=False)
        self.assertIn(state["log_path"], "".join(rows))
        self.assertEqual(rows[-2:], ["Step 5 stopped", "E: Failed to fetch a package"])


class InstallerCommands(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "state.json"
        self.log = self.path.with_name("install.log")
        state = sample()
        state.update(log_path=str(self.log), activity=[])
        self.path.write_text(json.dumps(state), encoding="utf-8")

    def command(self, sub, *args):
        return [sys.executable, "-IB", tui.__file__, sub, "--state", self.path, *args]

    def run_child(self, source, *args):
        return self.command("run", "--step", "4", "--pct-start", "72", "--pct-end", "94",
                            *args, "--", sys.executable, "-IB", "-c", source)

    def test_nested_setup_keeps_sudo_terminal_and_separate_process_group(self):
        # Model the authenticated launcher's controlling TTY without invoking sudo.
        def attach_terminal():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        probe = (
            "import json, os, sys\n"
            "tty = os.open('/dev/tty', os.O_RDONLY)\n"
            "print(json.dumps([os.getsid(0), os.tcgetpgrp(tty), os.getpgrp(), "
            "int(sys.argv[1]), int(sys.argv[2]), os.path.samefile(0, os.devnull)]))"
        )
        command = self.command("run", "--step", "4", "--", "/bin/sh", "-c",
                               '"$@" "$$" "$PPID"; exit $?', "_", sys.executable, "-IB", "-c", probe)
        master, slave = os.openpty()
        try:
            result = subprocess.run(command, stdin=slave, preexec_fn=attach_terminal,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        finally:
            os.close(master)
            os.close(slave)
        state = json.loads(self.path.read_text(encoding="utf-8"))
        session, foreground, group, shell_pid, launcher_pid, no_input = json.loads(state["activity"][-1])
        self.assertEqual(session, launcher_pid)
        self.assertEqual(foreground, launcher_pid)
        self.assertEqual(group, shell_pid)
        self.assertNotEqual(group, foreground)
        self.assertTrue(no_input)

    def test_sudo_failure_survives_monitor_recovery_and_generic_apt_error(self):
        cause = "sudo: a password is required"
        summary = "Setup stopped. APT could not refresh the distribution package lists."
        result = subprocess.run(self.run_child(
            f'print({cause!r}); print("Restoring background checks\\n" * 8); '
            f'print("Background monitor active."); print({summary!r}); '
            'print("Linux may keep packages or updates already installed."); raise SystemExit(1)'),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(cause, result.stdout)
        self.assertIn(summary, result.stdout)
        state = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(state["callout"]["lines"][0], cause)

    def test_non_tty_keeps_first_error_after_chatty_tail_and_preserves_exit_code(self):
        result = subprocess.run(self.run_child(
            'print("\\x1b[31mE: Failed to fetch package index\\x1b[0m"); '
            'print("Hash details\\n" * 80); print("Setup stopped. Retry later."); raise SystemExit(42)'),
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertIn("E: Failed to fetch package index", result.stdout)
        self.assertIn("Setup stopped. Retry later.", result.stdout)
        self.assertIn(str(self.log), result.stdout)
        self.assertNotIn("Hash details", result.stdout)
        self.assertNotIn("\x1b", result.stdout)
        self.assertIn("Hash details", self.log.read_text(encoding="utf-8"))
        self.assertIn("Failed to fetch", self.path.read_text(encoding="utf-8"))

    def test_verbose_output_and_final_setup_warning(self):
        source = 'print("Raw build details"); print("WARNING\\nMonitoring could not start.")'
        result = subprocess.run(self.run_child(source, "--verbose"), capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "Raw build details\nWARNING\nMonitoring could not start.\n")
        state = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(state["steps"][4]["status"], "warn")
        self.assertEqual(state["setup_warning"], "Monitoring could not start.")

    def test_log_rejects_links_before_running_a_command(self):
        original = self.log.with_name("private.txt")
        original.write_text("untouched", encoding="utf-8")
        original.chmod(0o600)
        for link in (self.log.symlink_to, self.log.hardlink_to):
            with self.subTest(link=link):
                link(original)
                result = subprocess.run(self.run_child('print("should not run")'), capture_output=True,
                                        text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("private installer log", result.stderr)
                self.assertEqual(original.read_text(), "untouched")
                self.log.unlink()

    def test_redirected_updates_print_one_message_without_redrawing(self):
        result = subprocess.run(self.command("update", "--draw", "--in-place", "--activity", "Ready"),
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "Ready\n")

    @staticmethod
    def resize(fd, cols, rows):
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    @contextmanager
    def terminal(self, command):
        master, slave = os.openpty()
        try:
            self.resize(master, 114, 42)
            original = termios.tcgetattr(slave)
            # Stale shell hints must not override the actual output PTY.
            env = dict(os.environ, TERM="xterm", NO_COLOR="1", LINES="50", COLUMNS="160")
            with subprocess.Popen(command, stdin=slave, stdout=slave, stderr=subprocess.PIPE, env=env) as proc:
                try:
                    yield master
                    self.assertEqual(proc.wait(timeout=5), 0, proc.stderr.read())
                    self.assertEqual(termios.tcgetattr(slave), original)
                finally:
                    if proc.poll() is None:
                        proc.kill()
        finally:
            os.close(master)
            os.close(slave)

    def read_until(self, fd, expected):
        output = bytearray()
        deadline = time.monotonic() + 5
        while expected not in output:
            if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                self.fail(f"Missing {expected!r} in {output[-300:]!r}")
            output.extend(os.read(fd, 8192))
        self.assertNotIn(b"\x1b[38;", output)
        return bytes(output)

    def test_half_typed_choice_remains_visible_across_shrink_and_grow(self):
        choice = self.path.with_name("choice.json")
        with self.terminal(self.command("menu", "--out", choice)) as fd:
            self.read_until(fd, b"Enter=Install")
            os.write(fd, b"1")
            self.read_until(fd, b"> 1")
            self.resize(fd, 34, 8)
            self.assertIn(b"Pages", self.read_until(fd, b"> 1"))
            self.resize(fd, 100, 32)
            self.assertIn(b"Choose your protection", self.read_until(fd, b"> 1"))
            os.write(fd, b"2\x7f0\n")
            self.read_until(fd, b"10:OFF")
            os.write(fd, b"\n")
        self.assertFalse(json.loads(choice.read_text())["options"]["10"])

    def test_final_prompt_redraws_result_and_accepts_enter(self):
        state = sample()
        state["callout"] = {"title": "Ready", "tone": "ok", "lines": ["Saved settings."]}
        self.path.write_text(json.dumps(state))
        with self.terminal(self.command("confirm", "open")) as fd:
            self.assertIn(b"COMPLETE", self.read_until(fd, b"Open HearthAV now?"))
            self.resize(fd, 36, 8)
            self.assertIn(b"Saved settings.", self.read_until(fd, b"Open HearthAV now?"))
            os.write(fd, b"\n")

    def test_install_chime_fires_once_after_100_percent_draw(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        state = sample()
        state["percent"] = 100
        state["callout"] = {"title": "Ready", "tone": "ok", "lines": ["Done."]}
        self.path.write_text(json.dumps(state), encoding="utf-8")

        events = []

        def fake_draw(lines, *, in_place=True):
            events.append(("draw", lines))

        def fake_chime():
            events.append(("chime",))

        # 1. update --draw --play-chime triggers chime strictly after _draw_screen.
        args = SimpleNamespace(
            state=str(self.path), step=None, status=None, detail=None, elapsed=None,
            percent=100, headline=None, activity=None, callout_json=None,
            draw=True, play_chime=True, verbose=False, in_place=True,
            no_activity=False, width=80, force_color=False, ascii=True,
        )
        with patch.object(tui, "_draw_screen", side_effect=fake_draw), \
                patch.object(tui, "_trigger_install_chime", side_effect=fake_chime):
            self.assertEqual(tui.cmd_update(args), 0)
        self.assertEqual([e[0] for e in events], ["draw", "chime"])

        # 2. update without --draw does not trigger chime even if --play-chime is set.
        events.clear()
        args.draw = False
        with patch.object(tui, "_draw_screen", side_effect=fake_draw), \
                patch.object(tui, "_trigger_install_chime", side_effect=fake_chime):
            self.assertEqual(tui.cmd_update(args), 0)
        self.assertEqual(events, [])

        # 3. confirm open --play-chime triggers chime once after first draw even across resizes.
        events.clear()
        confirm_args = SimpleNamespace(width=80, force_color=False, ascii=True, verbose=False, play_chime=True)

        def fake_read(_prompt, redraw):
            redraw(80, 24)
            redraw(100, 30)
            return ""

        with patch.object(tui, "_read_tty_line", side_effect=fake_read), \
                patch.object(tui, "_draw_screen", side_effect=fake_draw), \
                patch.object(tui, "_trigger_install_chime", side_effect=fake_chime):
            self.assertTrue(tui._confirm(state, "open", confirm_args))
        self.assertEqual([e[0] for e in events], ["draw", "chime", "draw"])

        # 4. confirm purge/uninstall never triggers chime even if --play-chime is set.
        events.clear()
        with patch.object(tui, "_read_tty_line", side_effect=fake_read), \
                patch.object(tui, "_draw_screen", side_effect=fake_draw), \
                patch.object(tui, "_trigger_install_chime", side_effect=fake_chime):
            self.assertFalse(tui._confirm(state, "purge", confirm_args))
        self.assertEqual([e[0] for e in events], ["draw", "draw"])

    def test_redirected_stdout_keeps_confirmation_on_terminal_and_restores_on_signal(self):
        master, slave = os.openpty()
        try:
            self.resize(master, 84, 25)
            original = termios.tcgetattr(slave)
            env = dict(os.environ, TERM="xterm", NO_COLOR="1")
            with subprocess.Popen(self.command("confirm", "purge"), stdin=slave, stdout=subprocess.PIPE,
                                  stderr=slave, env=env) as proc:
                try:
                    self.read_until(master, b"Type PURGE")
                finally:
                    proc.terminate()
                self.assertEqual(proc.wait(timeout=5), 143)
                self.assertEqual(proc.stdout.read(), b"")
                self.assertEqual(termios.tcgetattr(slave), original)
        finally:
            os.close(master)
            os.close(slave)

    def test_menu_redraws_while_waiting_and_accepts_multi_digit_choice(self):
        choice = self.path.with_name("choice.json")
        with self.terminal(self.command("menu", "--out", choice)) as fd:
            self.read_until(fd, b"hearthav@")
            self.resize(fd, 40, 9)
            self.read_until(fd, b"Pages")
            os.write(fd, b"10\n")
            self.read_until(fd, b"10:OFF")
            os.write(fd, b"\n")
        self.assertFalse(json.loads(choice.read_text(encoding="utf-8"))["options"]["10"])

    def test_purge_prompt_survives_resize_and_enter_cancels(self):
        choice = self.path.with_name("choice.json")
        with self.terminal(self.command("menu", "--out", choice)) as fd:
            self.read_until(fd, b"Enter=Install")
            os.write(fd, b"p\n")
            self.read_until(fd, b"Enter cancels.")
            self.resize(fd, 37, 12)
            self.read_until(fd, b"Type PURGE")
            os.write(fd, b"\n")
            self.read_until(fd, b"cancelled.")
            os.write(fd, b"q\n")
        self.assertEqual(json.loads(choice.read_text(encoding="utf-8")), {"action": "quit"})

    def test_running_command_reflows_without_new_output(self):
        stop = self.path.with_name("done")
        source = (f"import time, pathlib\nend = time.monotonic() + 12\n"
                  f"while time.monotonic() < end and not pathlib.Path({str(stop)!r}).exists(): time.sleep(.05)")
        with self.terminal(self.run_child(source)) as fd:
            try:
                self.read_until(fd, b"hearthav@")
                self.resize(fd, 28, 5)
                self.read_until(fd, b"% Installing HearthAV")
            finally:
                stop.touch()
