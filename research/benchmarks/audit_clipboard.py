# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in desktop control. Run with /usr/bin/python3 -IB and --xvfb /path/to/Xvfb.

Never supply an existing display. Two GTK clients exchange only fixed synthetic
selections on a new, authenticated X server. Command analysis is a test double.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from types import SimpleNamespace

APP = Path(__file__).resolve().parents[2] / "HearthAV"
SAMPLES = {"command": "  ls -la\n", "slow": "pwd", "label": "Blue label", "new": "Green label"}
SAMPLES["limit"] = "echo " + "é" * ((256 * 1024 - 6) // 2) + "\n"
SAMPLES["over"] = SAMPLES["limit"] + "a"
PRIVATE = "x-kde-passwordManagerHint"


def require(condition, step):
    if not condition:
        raise RuntimeError(step)


@contextmanager
def private_display(binary):
    with tempfile.TemporaryDirectory(prefix="hearth-x11-", dir="/tmp") as folder:
        home = Path(folder)
        auth = home / "authority"
        # A random MIT cookie is written directly to a private Xauthority
        # file. Xvfb allocates a free display via its dedicated startup pipe.
        fields = (b"", b"", b"MIT-MAGIC-COOKIE-1", secrets.token_bytes(16))
        auth.write_bytes(struct.pack("!H", 65535) + b"".join(struct.pack("!H", len(f)) + f for f in fields))
        os.environ.clear()
        os.environ.update(HOME=folder, PATH="/usr/bin:/bin", LANG="C.UTF-8", TMPDIR=folder,
                          XDG_RUNTIME_DIR=folder, XAUTHORITY=str(auth), GDK_BACKEND="x11",
                          DBUS_SESSION_BUS_ADDRESS="disabled:", GSETTINGS_BACKEND="memory",
                          NO_AT_BRIDGE="1", GIO_USE_VFS="local", GTK_IM_MODULE="gtk-im-context-simple")
        os.chdir(home)
        read, write = os.pipe()
        try:
            server = subprocess.Popen([str(binary), "-displayfd", str(write), "-auth", str(auth),
                                       "-nolisten", "tcp", "-noreset", "-screen", "0", "1152x864x24"],
                                      pass_fds=(write,), stderr=subprocess.DEVNULL)
        except OSError:
            os.close(read)
            raise
        finally:
            os.close(write)
        try:
            require(select.select([read], [], [], 8)[0], "Xvfb startup timed out")
            display = os.read(read, 16).strip()
            require(display.isdigit() and server.poll() is None, "Private Xvfb unavailable")
            os.environ["DISPLAY"] = ":" + display.decode("ascii")
            yield
        finally:
            os.close(read)
            server.terminate()
            try:
                server.wait(3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def gtk():
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, Gdk, GLib
    require(Gtk.init_check()[0], "GTK initialization failed")
    display = Gdk.Display.get_default()
    require(display.get_name() == os.environ["DISPLAY"] and display.supports_selection_notification(),
            "Expected the private X server with selection notifications")
    return Gtk, Gdk, GLib


def owner(channel):
    """Separate GTK client, so reads and writes really pass through X11."""
    Gtk, Gdk, GLib = gtk()
    selection = Gdk.SELECTION_CLIPBOARD
    regular = Gtk.Clipboard.get(selection)
    primary = Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY)
    reads = 0

    def provide(_, data, info, stamp):
        nonlocal reads
        reads += 1
        data.set_text(SAMPLES["slow"], -1)

    providers = {}
    for name, types in (("unmarked", ("UTF8_STRING",)), ("private", ("UTF8_STRING", PRIVATE))):
        widget = providers[name] = Gtk.Invisible.new()
        widget.realize()
        for i, mime in enumerate(types):
            Gtk.selection_add_target(widget, selection, Gdk.Atom.intern(mime, False), i)
        widget.connect("selection-get", provide)

    def reply(value):
        channel.send(json.dumps(value).encode("ascii"))

    def event(*_):
        op = channel.recv(64).decode("ascii")
        if not op:
            Gtk.main_quit()
            return False
        if op in ("read", "read-primary"):
            clip = regular if op == "read" else primary
            clip.request_text(lambda _, text, *_args: reply(text))
            return True
        if op in ("compare-limit", "compare-over"):
            expected = SAMPLES[op.removeprefix("compare-")]
            regular.request_text(lambda _, text, *_args: reply(text == expected))
            return True
        if op in providers:
            require(Gtk.selection_owner_set(providers[op], selection, Gdk.CURRENT_TIME), "selection refused")
        elif op == "primary":
            primary.set_text(SAMPLES["slow"], -1)
        elif op != "counts":
            regular.set_text(SAMPLES[op], -1)
        Gdk.Display.get_default().sync()
        reply(reads)
        return True

    GLib.io_add_watch(channel.fileno(), GLib.PRIORITY_DEFAULT, GLib.IO_IN | GLib.IO_HUP, event)
    Gtk.main()


def exercise(channel):
    Gtk, Gdk, GLib = gtk()
    sys.path.insert(0, str(APP))
    import bash_inspector
    import desktop

    def until(predicate, step):
        loop = GLib.MainLoop()
        deadline = time.monotonic() + 4

        def poll():
            if errors or predicate() or time.monotonic() >= deadline:
                loop.quit()
                return False
            return True

        GLib.timeout_add(5, poll)
        loop.run()
        require(not errors, "GTK callback failed during " + step)
        require(predicate(), "Timed out at " + step)

    def settle():
        end = time.monotonic() + 0.15
        until(lambda: time.monotonic() >= end, "event drain")

    def exchange(op):
        channel.send(op.encode("ascii"))
        until(lambda: select.select([channel], [], [], 0)[0], "owner " + op)
        return json.loads(channel.recv(1024))

    errors = []
    sys.excepthook = lambda kind, value, tb: errors.append(value)
    calls = []
    gate = threading.Event()
    gate.set()

    def analyze(text):
        calls.append(text)
        require(gate.wait(8), "analysis gate")
        return "T0", ["Synthetic analysis finished."]

    watcher = bash_inspector.create()
    watcher.analyze = analyze
    panel = watcher.drawer

    def key(keyval, control=False):
        # Dispatch a synthetic event to the actual shortcut handler without
        # constructing the console or starting desktop services.
        event = Gdk.Event.new(Gdk.EventType.KEY_PRESS)
        event.keyval = keyval
        event.state = Gdk.ModifierType.CONTROL_MASK if control else Gdk.ModifierType(0)
        require(desktop.Window.shortcut(SimpleNamespace(inspector=watcher), None, event), "shortcut refused")

    def reviewed(op):
        until(lambda: watcher.pending == SAMPLES[op] and not panel.busy, op + " review")
        require(panel.heading.get_text() == "Low risk" and "Clipboard cleared" in panel.note.get_text(),
                "Expected completed review and confirmed clear")
        require(exchange("read") == "", "Other GTK client did not see an empty clipboard")

    try:
        exchange("primary")
        settle()
        require(not calls and exchange("read-primary") == SAMPLES["slow"], "primary selection changed")
        exchange("command")
        reviewed("command")
        panel.copy.clicked()
        until(lambda: watcher.pending is None, "copy")
        settle()
        require(exchange("read") == SAMPLES["command"] and calls == [SAMPLES["command"]], "exact copy")
        print("PASS automatic inspection, confirmed clear and exact copy", flush=True)

        exchange("label")
        settle()
        require(watcher.pending is None and len(calls) == 1, "plain text should be skipped")
        key(Gdk.KEY_k, control=True)
        reviewed("label")
        panel.discard.clicked()
        require(watcher.pending is None and exchange("read") == "", "discard")
        print("PASS automatic plain-text skip, manual inspection and discard", flush=True)

        exchange("unmarked")
        reviewed("slow")
        panel.discard.clicked()
        delivered = exchange("counts")
        require(delivered > 0, "unmarked control did not serve text")
        exchange("private")
        settle()
        targets = []
        watcher.clipboard.request_targets(lambda _, atoms, *_args: targets.extend(a.name() for a in atoms))
        until(lambda: PRIVATE in targets, "private format advertised")
        require(watcher.pending is None, "private text automatically inspected")
        key(Gdk.KEY_k, control=True)
        until(lambda: watcher.pending == "", "manual skip notice")
        require(not panel.copy.get_visible() and exchange("counts") == delivered, "private text was requested")
        key(Gdk.KEY_Escape)
        require(watcher.pending is None, "dismiss manual notice")
        print("PASS matched providers, private-format refusal and manual skip notice", flush=True)

        exchange("limit")
        reviewed("limit")
        panel.copy.clicked()
        until(lambda: watcher.pending is None, "limit copy")
        require(exchange("compare-limit"), "boundary copy changed")
        exchange("over")
        settle()
        require(watcher.pending is None, "oversize text automatically inspected")
        key(Gdk.KEY_k, control=True)
        until(lambda: watcher.pending == "", "oversize notice")
        require(exchange("compare-over") and len(calls) == 4, "oversize text changed or analyzed")
        key(Gdk.KEY_Escape)
        print("PASS 256 KiB multibyte copy and one-byte-over refusal", flush=True)

        gate.clear()
        exchange("slow")
        until(lambda: panel.busy and len(calls) == 5, "delayed review")
        key(Gdk.KEY_Escape)
        until(lambda: watcher.pending is None, "early restore")
        gate.set()
        until(lambda: not watcher.working, "late worker result")
        require(exchange("read") == SAMPLES["slow"] and watcher.pending is None, "early copy")

        gate.clear()
        exchange("command")
        until(lambda: panel.busy and len(calls) == 6, "replacement review")
        exchange("new")
        until(lambda: watcher.pending is None, "new owner")
        gate.set()
        until(lambda: not watcher.working, "stale result")
        require(exchange("read") == SAMPLES["new"], "newer label changed")
        watcher.disable()
        exchange("slow")
        settle()
        require(len(calls) == 6 and exchange("read") == SAMPLES["slow"], "listener after disable")
        require(exchange("read-primary") == SAMPLES["slow"], "primary selection not preserved")
        require(not errors, "GTK callback failed")
        print("PASS early close, replacement, disable and primary selection", flush=True)
    finally:
        gate.set()
        watcher.disable()
        panel.destroy()
        sys.excepthook = sys.__excepthook__


def wait_for_owner(pid):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        child, status = os.waitpid(pid, os.WNOHANG)
        if child:
            return status
        time.sleep(0.01)
    os.kill(pid, signal.SIGKILL)
    return os.waitpid(pid, 0)[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xvfb", required=True, type=Path, help="trusted Xvfb executable")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and os.geteuid() != 0,
            "Use /usr/bin/python3 -IB as an unprivileged user")
    os.umask(0o077)
    with private_display(args.xvfb.resolve(strict=True)):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        pid = os.fork()  # Fork before either process imports GTK.
        if not pid:
            parent.close()
            try:
                owner(child)
            except BaseException:
                traceback.print_exc()
                os._exit(1)
            os._exit(0)
        child.close()
        try:
            exercise(parent)
        finally:
            parent.close()
            status = wait_for_owner(pid)
        require(status == 0, "GTK owner failed")


if __name__ == "__main__":
    main()
