#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Run the installed GTK windows without the optional Wayland positioning library.

Use the dedicated Rocky KVM account with the validated setup bundle, active
installation, desktop_lifecycle.py and guest_wayland.py. Weston has a private
headless output. The panel receives fabricated labels only. No clipboard or
shell commands are sent to the inspector.
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile


def check(home, work, app, stack):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from guest_wayland import stop, require
    import desktop_lifecycle

    os.environ.clear()
    os.environ.update(HOME=str(home), LANG="C.UTF-8", PATH="/usr/bin:/bin",
                      XDG_RUNTIME_DIR=str(work), GDK_BACKEND="wayland", GSETTINGS_BACKEND="memory",
                      NO_AT_BRIDGE="1", DBUS_SESSION_BUS_ADDRESS="disabled:")
    os.chdir(work)
    compositor = subprocess.Popen(["/usr/bin/weston", "--backend=headless", "--no-config",
                                   "--renderer=pixman", "--socket=private-display", "--idle-time=0",
                                   "--width=1366", "--height=768", "--log=weston.log"],
                                  stdin=subprocess.DEVNULL, env=dict(os.environ, HOME=str(work)))
    stack.callback(stop, compositor)

    def wait(predicate, phase, pump=None):
        until = time.monotonic() + 10
        while compositor.poll() is None and time.monotonic() < until:
            if pump:
                pump()
            if predicate():
                return
            time.sleep(.01)
        raise RuntimeError(f"Private Weston check failed during {phase}")

    wait(lambda: (work / "private-display").is_socket(), "startup")
    os.environ["WAYLAND_DISPLAY"] = "private-display"
    sys.path.insert(0, str(app))
    import bash_drawer
    import gi
    try:
        gi.require_version("GtkLayerShell", "0.1")
    except ValueError:
        pass
    else:
        raise RuntimeError("This trial needs the library to be absent")
    from gi.repository import Gtk, Gdk, GLib
    context = GLib.MainContext.default()
    display = Gdk.Display.get_default()
    require(display is not None and display.get_name() == "private-display", "Wrong display")
    desktop_lifecycle.window_check()
    panel = bash_drawer.Drawer(wayland=True)
    stack.callback(panel.destroy)
    require(not panel.window.get_focus_on_map(), "Panel requests focus")
    choices = []
    panel.on_close = choices.append

    def settle(predicate, phase):
        wait(predicate, phase, lambda: context.iteration(False))

    def mapped():
        return panel.window.get_mapped() and panel.revealer.get_child_revealed()

    panel.unavailable()
    settle(mapped, "manual notice")
    require(not panel.copy.get_visible() and panel.discard.get_visible(), "Unexpected choices")
    panel.discard.clicked()
    panel.hide()
    settle(lambda: not panel.window.get_mapped(), "close")
    for level in ("T0", "T1", "T2", "T3", "T4", "unknown"):
        panel.loading()
        settle(mapped, "loading")
        require(panel.busy and panel.copy.get_visible() and panel.discard.get_visible(), "Missing choices")
        panel.cleared(True)
        panel.result(level, ["Synthetic step", "Review only"])
        settle(panel.report.get_mapped, "result")
        require(panel.heading.get_text() == bash_drawer.VERDICTS[level][0] and not panel.busy,
                "Wrong result")
        panel.discard.clicked()
        panel.hide()
        settle(lambda: not panel.window.get_mapped(), "dismissal")
        require(not panel.steps.get_children(), "Stale panel contents")
    require(choices == [False] * 7, "Unexpected copy request")
    return dict(compositor="weston-headless", gtk=Gtk.get_major_version(), layer_available=False,
                mapped=7, dismissals=len(choices), copy_requests=sum(choices), focus_on_map=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("installer", type=Path)
    args = parser.parse_args()
    if (not sys.flags.isolated or os.getuid() != os.geteuid() or not os.getuid()
            or os.uname().nodename != "hearth-rocky"
            or subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() != b"kvm"):
        parser.error("Use the unprivileged account on the dedicated Rocky KVM guest")
    os.umask(0o077)
    home = Path.home()
    app = home / ".local/share/hearthav-desktop"
    if app.resolve(strict=True) != app or app.stat().st_uid != os.getuid():
        parser.error("Expected the guest installation")
    with zipfile.ZipFile(args.installer) as bundle:
        for file in ("desktop.py", "bash_drawer.py", "alloy.py"):
            if (app / file).read_bytes() != bundle.read(file):
                parser.error("Unexpected application version")
    with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
        result = check(home, Path(folder), app, stack)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
