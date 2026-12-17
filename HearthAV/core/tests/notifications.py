#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the notification action on a private test bus without starting an app."""
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from gi.repository import Gio, GLib

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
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
            for payload in ((8, "review"), (7, "forged"), (7, "review")):
                if payload == (7, "review") and len(received) == 1:
                    continue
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
            if len(results) == 2 or proc.returncode:
                loop.quit()
                return False
        proc = subprocess.Popen(["/usr/bin/python3", "-IB", __file__, "client", str(len(results))],
                                stdout=subprocess.PIPE, env={"DBUS_SESSION_BUS_ADDRESS": bus.get_bus_address()})
        return True

    GLib.timeout_add(75, next_case)
    GLib.timeout_add_seconds(7, loop.quit)
    try:
        loop.run()
        assert results == [b"1", b"1"] and proc.returncode == 0
        assert len(received) == 2
        for data in received:
            assert data[:3] == ("HearthAV", 0, "security-high")
            assert data[5:] == (["review", "View activity"], {}, 30000)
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
        with patch.object(os, "execl") as launch:
            assert notify.review_action()
            if sys.argv[2] == "1":
                launch.assert_called_once_with("/usr/bin/hearthav", "hearthav", "gui", "--activity")
            else:
                launch.assert_not_called()
