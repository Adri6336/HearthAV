#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check GNOME Shell integration in an isolated Fedora Workstation live VM.

Use the verified Fedora Workstation 45 ISO, virtual display, no NIC, no
persistent drives or shared clipboard and the stock liveuser account.
Install the preview members and .desktop-install stamp in the ordinary
preview directory. Run 'install' in the first graphical session, then
'activation' after starting a new graphical login. The controller enforces
a 95 second deadline for each phase. To test an existing broken v1 copy,
run 'replace' after updating the preview and then log in again. No fixture is evaluated as a command.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time


def require(ok, issue):
    if not ok:
        raise RuntimeError(issue)


def scope():
    require(os.geteuid() == os.getuid() == 1000 and Path.home() == Path("/home/liveuser")
            and {n for _, n in socket.if_nameindex()} == {"lo"}
            and "root=live:CDLABEL=Fedora-WS-Live-45" in Path("/proc/cmdline").read_text()
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm"
            and subprocess.check_output(["findmnt", "-no", "SOURCE", "/"]).strip() == b"LiveOS_rootfs"
            and subprocess.check_output(["getenforce"]).strip() == b"Enforcing",
            "Use only an isolated disposable Fedora Workstation 45 live guest")
    require(os.environ.get("XDG_CURRENT_DESKTOP") == "GNOME" and
            os.environ.get("XDG_SESSION_TYPE") == "wayland", "Wrong desktop")
    app = Path.home() / ".local/share/hearthav-desktop"
    require(app.resolve(strict=True) == app and app.stat().st_uid == os.getuid()
            and (app / ".desktop-install").read_text() == "HearthAV desktop preview v1\n",
            "Expected a fresh preview")
    return app


def report(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def helpers(app):
    """Confirm the exact test helper count in this guest account."""
    found = set()
    suffix = b"\0" + os.fsencode(app / "bash_inspector.py") + b"\0--gnome\0"
    for folder in Path("/proc").iterdir():
        if not folder.name.isdecimal():
            continue
        try:
            if folder.stat().st_uid == os.getuid() and (folder / "cmdline").read_bytes().endswith(suffix):
                found.add(int(folder.name))
        except (PermissionError, ProcessLookupError, FileNotFoundError):
            continue
    return found


def trial(app, bridge, preferences):
    import events
    import gi
    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi, Gdk, Gio, GLib, Gtk
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    context = GLib.MainContext.default()

    def call(name, path, method, arg):
        return bus.call_sync(name, path, name, method, GLib.Variant("(s)", (arg,)), None,
                             Gio.DBusCallFlags.NONE, 4000, None).unpack()[0]

    def owner():
        def query(method):
            return call("org.freedesktop.DBus", "/org/freedesktop/DBus", method, bridge.BUS)
        return query("GetConnectionUnixProcessID") if query("NameHasOwner") else None

    def state():
        row = call("org.gnome.Shell.Extensions", "/org/gnome/Shell/Extensions",
                   "GetExtensionInfo", bridge.UUID)
        return row.get("state")

    def wait(test, step, seconds=6):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            for _ in range(30):
                if not context.iteration(False):
                    break
            result = test()
            if result:
                return result
            time.sleep(.025)
        raise RuntimeError("Timeout checking " + step)

    def settle(seconds=.55):
        target = time.monotonic() + seconds
        wait(lambda: time.monotonic() >= target, "settle")

    def change(enabled):
        with closing(events.Log()) as log:
            preferences.save({"bash_inspector": enabled}, log)
            require(preferences.read(log)["bash_inspector"] is enabled, "Preference mismatch")

    def extension(operation):
        subprocess.run(["/usr/bin/gnome-extensions", operation, bridge.UUID], check=True, timeout=8)

    def stopped():
        return not owner() and not helpers(app)

    def active():
        pid = owner()
        return pid if pid and helpers(app) == {pid} else None

    def drawer_control(pid, label):
        desktop = Atspi.get_desktop(0)
        entries = [desktop.get_child_at_index(i) for i in range(desktop.get_child_count())]
        todo = [entry for entry in entries if entry and entry.get_process_id() == pid]
        seen, control, low_risk = 0, None, False
        while todo:
            item = todo.pop()
            seen += 1
            require(seen <= 256, "Unexpected drawer tree")
            if item.get_name() == label and item.get_role() == Atspi.Role.PUSH_BUTTON:
                control = item
            if item.get_name() == "Low risk" and item.get_role() == Atspi.Role.LABEL:
                low_risk = True
            todo.extend(child for i in range(item.get_child_count())
                        if (child := item.get_child_at_index(i)))

        if low_risk:
            return control

    require(bridge.installed() and stopped() and state() != 1, "Unexpected initial listener")
    require(Atspi.init() == 0, "AT-SPI unavailable")
    start = time.monotonic()
    extension("enable")
    window = None
    try:
        settle(1.5)
        status = state()
        report(phase="activation", shell_state=status)
        require(status == 1, "GNOME extension failed to activate")
        wait(stopped, "opt-out before first copy")
        window = Gtk.Window(title="Private clipboard control")
        window.set_default_size(520, 310)
        window.add(Gtk.Entry())
        window.show_all()
        window.present()
        wait(window.get_mapped, "visible test window")
        report(phase="mapped", focus=window.is_active())
        wait(window.is_active, "test window focus", 40)
        clip = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)

        def copy(value):
            require(window.is_active(), "Unexpected selection owner")
            clip.set_text(value, -1)
            settle()

        def exact(value):
            require(window.is_active(), "Test window lost focus")
            require(clip.wait_for_text() == value, "Unexpected selection")

        # The first interaction is always a write. Never report clipboard data.
        initial, prose, sample, last = "pwd", "Meeting at ten on Tuesday.", "ls -la", "echo final"
        copy(initial)
        exact(initial)
        require(stopped(), "Helper started without consent")
        report(phase="before", unchanged=True, helpers=0)
        change(True)
        pid = wait(active, "one registered helper", 10)
        settle()
        exact(initial)
        copy(prose)
        exact(prose)
        require(active() == pid, "Registration changed")
        report(phase="enabled", primed_unchanged=True, prose_unchanged=True, helpers=1)
        copy(sample)
        button = wait(lambda: drawer_control(pid, "Close and Copy"), "real review drawer verdict", 10)
        settle()
        require(active() == pid, "Wrong review process")
        exact("")
        report(phase="review", cleared=True, low_risk=True)
        require(button.get_action_iface().do_action(0), "Restore was not accepted")
        settle(1.2)
        exact(sample)
        report(phase="restore", exact=True)
        change(False)
        wait(stopped, "helper exit on revocation")
        copy(last)
        exact(last)
        require(stopped() and state() == 1, "Consent failed to take effect")
        report(phase="after", unchanged=True, helpers=0)
        change(True)
        again = wait(active, "registered again", 10)
        settle()
        exact(last)
        copy(sample)
        discard = wait(lambda: drawer_control(again, "Close and Discard"), "second review", 10)
        exact("")
        require(discard.get_action_iface().do_action(0), "Discard was not accepted")
        settle(1.2)
        exact("")
        require(active() == again, "Listener lost after discard")
        report(phase="discard", low_risk=True, empty=True, reenabled=True)
        change(False)
        wait(stopped, "second opt-out")
    finally:
        if window:
            window.destroy()
        if preferences.read()["bash_inspector"]:
            change(False)
        extension("disable")
    wait(lambda: state() == 2 and stopped(), "extension shutdown")
    report(phase="complete", disabled=True, elapsed_s=round(time.monotonic() - start, 3))


def replace_fixture(app, bridge):
    """Rehearse just the user repair, and only for the exact old fixture."""
    from gi.repository import Gio, GLib
    import hashlib
    root = Path.home() / ".local/share/gnome-shell/extensions" / bridge.UUID
    expected = {
        "metadata.json": "1c6c3eb010977cbf86c1ee048c5d4c61c82a5c7f543cd09730e4aea09bfb9fdc",
        "extension.js": "12df57705fb2d2a0176308ede249b8d3abfaba2ef42b833c7206aa1e5d9bba95",
    }

    def verify():
        require(root.resolve(strict=True) == root and root.stat().st_uid == os.getuid()
                and {p.name for p in root.iterdir()} == set(expected), "Unexpected fixture layout")
        for name, digest in expected.items():
            file = root / name
            require(not file.is_symlink() and file.is_file() and file.stat().st_nlink == 1
                    and file.stat().st_uid == os.getuid() and file.stat().st_size < 65536
                    and hashlib.sha256(file.read_bytes()).hexdigest() == digest, "Wrong fixture file")
        require(not helpers(app), "Unexpected listener")

    def run(action):
        subprocess.run(["/usr/bin/gnome-extensions", action, bridge.UUID], check=True, timeout=10)

    verify()
    time.sleep(6)
    run("info")
    run("enable")
    time.sleep(2)
    run("info")
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    service = "org.gnome.Shell.Extensions"
    info, = bus.call_sync(service, "/org/gnome/Shell/Extensions", service, "GetExtensionInfo",
                          GLib.Variant("(s)", (bridge.UUID,)), None, Gio.DBusCallFlags.NONE,
                          4000, None).unpack()
    require(info["state"] == 3 and info["enabled"] and "is_wayland_compositor" in info["error"],
            "Did not reproduce previous activation error")
    report(phase="old_copy", enabled=True, shell_state=3, exact_version=1)
    run("disable")
    verify()
    run("uninstall")
    require(not root.exists() and not bridge.installed(), "Previous fixture remained")
    bridge.install()
    require(bridge.installed() and json.loads((root / "metadata.json").read_bytes())["version"] == 2,
            "Missing new extension")
    report(phase="reinstall", version=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("phase", choices=("install", "replace", "activation"))
    args = parser.parse_args()
    app = scope()
    sys.path.insert(0, str(app))
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk
    import bash_gnome
    import bash_inspector
    import bash_wayland
    import preferences
    import scanner
    require(scanner.STATE == Path.home() / ".local/state/hearthav-desktop", "Unexpected state directory")
    require(Gtk.init_check()[0] and bash_inspector.wayland() and bash_inspector.available()
            and not bash_wayland.available(), "GNOME fallback does not apply")
    require(not preferences.read()["bash_inspector"], "Expected initial opt-out")
    if args.phase == "install":
        require(not bash_gnome.installed(), "Unexpected extension")
        bash_gnome.install()
        require(bash_gnome.installed(), "Installation incomplete")
        report(phase="install", initial_consent=False, data_control=False)
    elif args.phase == "replace":
        replace_fixture(app, bash_gnome)
    else:
        trial(app, bash_gnome, preferences)


if __name__ == "__main__":
    main()
