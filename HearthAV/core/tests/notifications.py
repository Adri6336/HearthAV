#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the notification action on a private test bus without starting an app."""
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from gi.repository import Gio, GLib

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import _paths  # noqa: F401
import notify

NAME = "org.freedesktop.Notifications"
PATH = "/org/freedesktop/Notifications"
XML = '''<node><interface name="org.freedesktop.Notifications">
 <method name="Notify">
 <arg type="s" direction="in"/><arg type="u" direction="in"/>
 <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/>
 <arg type="as" direction="in"/><arg type="a{sv}" direction="in"/><arg type="i" direction="in"/>
 <arg type="u" direction="out"/>
 </method></interface></node>'''


CASES = (("Review activity", None), ("New security activity", "review"),
         ("Major intrusion alert", "review"), ("Protection or integrity check failed", "guide"),
         ("Possible threat", "guide"))


def test():
    bus = Gio.TestDBus.new(Gio.TestDBusFlags.NONE)
    bus.up()
    loop = GLib.MainLoop()
    received = []
    results = []

    def callback(conn, sender, path, iface, method, args, invocation):
        received.append(args.unpack())
        invocation.return_value(GLib.Variant("(u)", (7,)))

        def respond():
            title, action = CASES[len(received)-1]
            critical = notify.NOTICES[title][0]
            forged = ((8, "review"), (8, "guide"), (7, "forged"))
            if not critical:
                forged += ((7, "guide"),)
            for payload in (*forged, (7, action or "dismiss")):
                conn.emit_signal(sender, PATH, NAME, "ActionInvoked", GLib.Variant("(us)", payload))
            conn.emit_signal(sender, PATH, NAME, "NotificationClosed", GLib.Variant("(uu)", (7, 2)))
            return False
        GLib.timeout_add(100, respond)

    flags = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
    channel = Gio.DBusConnection.new_for_address_sync(bus.get_bus_address(), flags, None, None)
    entry = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]
    reg = channel.register_object(PATH, entry, callback)
    name = Gio.bus_own_name_on_connection(channel, NAME, Gio.BusNameOwnerFlags.NONE, None, None)
    proc = None

    def next_case():
        nonlocal proc
        if proc:
            if proc.poll() is None:
                return True
            results.append(proc.communicate()[0])
            if len(results) == len(CASES) or proc.returncode:
                loop.quit()
                return False
        proc = subprocess.Popen(["/usr/bin/python3", "-IB", __file__, "client", str(len(results))],
                                stdout=subprocess.PIPE, env={"DBUS_SESSION_BUS_ADDRESS": bus.get_bus_address()})
        return True

    GLib.timeout_add(75, next_case)
    GLib.timeout_add_seconds(7, loop.quit)
    try:
        loop.run()
        assert results == [b"1"] * len(CASES) and proc.returncode == 0
        assert len(received) == len(CASES)
        for data, (title, action) in zip(received, CASES):
            critical = notify.NOTICES[title][0]
            assert data[:3] == ("HearthAV", 0, "dialog-error" if critical else "security-high")
            assert data[3:5] == ("HearthAV — " + title, notify.notice_body(title))
            expected_actions = (
                ["review", "View activity", "guide", "Open recovery guide"]
                if critical else ["review", "View activity"]
            )
            assert data[5] == expected_actions
            assert data[6:] == (({"urgency": 2}, 0) if critical else ({}, 30000))
    finally:
        if proc and proc.poll() is None:
            proc.kill()
            proc.wait()
        channel.unregister_object(reg)
        Gio.bus_unown_name(name)
        channel.close_sync()
        del channel
        bus.down()
    print("PASS isolated D-Bus notification, dismissal, forged actions, review")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        test()
    else:
        title, action = CASES[int(sys.argv[2])]
        proceed = title == "Possible threat"
        with patch.object(os, "execl") as launch, patch.object(notify, "recovery_guide", return_value=proceed) as guide:
            assert notify.review_action(title)
            if action == "guide":
                guide.assert_called_once_with(title)
            else:
                guide.assert_not_called()
            if action == "review" or proceed:
                launch.assert_called_once_with("/usr/bin/hearthav", "hearthav", "gui", "--activity")
            else:
                launch.assert_not_called()
