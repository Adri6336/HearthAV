#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Count direct monitor notifications in a disposable, headless KVM account.

Run with systemd-run --user --pipe --wait --collect -p PrivateNetwork=yes.
No desktop or other notification service may be present. Use a temporary
home, a synthetic event log and a receiver on the test account's user bus.
The audio call is replaced. Only classes, urgency and timings leave the test.
"""
import argparse
from contextlib import closing
import hashlib
import inspect
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

from gi.repository import Gio, GLib

DBUS = "org.freedesktop.DBus"
SERVICE = "org.freedesktop.Notifications"
PATH = "/org/freedesktop/Notifications"
XML = """<node><interface name="org.freedesktop.Notifications">
<method name="GetCapabilities"><arg type="as" direction="out"/></method>
<method name="GetServerInformation">
<arg type="s" direction="out"/><arg type="s" direction="out"/>
<arg type="s" direction="out"/><arg type="s" direction="out"/></method>
<method name="Notify">
<arg type="s" direction="in"/><arg type="u" direction="in"/><arg type="s" direction="in"/>
<arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="as" direction="in"/>
<arg type="a{sv}" direction="in"/><arg type="i" direction="in"/>
<arg type="u" direction="out"/></method>
<method name="CloseNotification"><arg type="u" direction="in"/></method>
</interface></node>"""
KINDS = {"Possible threat": "match", "Major intrusion alert": "major", "Activity needs review": "review"}


def require(test, problem):
    if not test:
        raise RuntimeError(problem)


class Receiver:
    def __init__(self, delay_ms=1400):
        self.calls = []
        self.delay_ms = delay_ms
        self.phase = "start"
        self.valid = True
        self.loop = GLib.MainLoop()
        self.thread = threading.Thread(target=self.loop.run, daemon=True)

    def task(self, method, arguments=None):
        return self.bus.call_sync(DBUS, "/org/freedesktop/DBus", DBUS, method,
                                  arguments, None, Gio.DBusCallFlags.NO_AUTO_START,
                                  3000, None).unpack()[0]

    def __enter__(self):
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        require(SERVICE not in self.task("ListActivatableNames") and
                not self.task("NameHasOwner", GLib.Variant("(s)", (SERVICE,))), "Nonempty notification bus")
        self.node = Gio.DBusNodeInfo.new_for_xml(XML)
        self.handler = self.bus.register_object(PATH, self.node.interfaces[0], self.receive, None, None)
        # DO_NOT_QUEUE only. Never request replacement.
        require(self.task("RequestName", GLib.Variant("(su)", (SERVICE, 4))) == 1, "Cannot own test service")
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.task("ReleaseName", GLib.Variant("(s)", (SERVICE,)))
        self.bus.unregister_object(self.handler)
        self.loop.quit()
        self.thread.join(3)

    def receive(self, bus, sender, path, interface, name, params, reply):
        if name == "GetCapabilities":
            reply.return_value(GLib.Variant("(as)", (["body"],)))
        elif name == "GetServerInformation":
            reply.return_value(GLib.Variant("(ssss)", ("test", "test", "1", "1.2")))
        elif name == "Notify":
            app, _, _, title, body, _, hints, expiry = params.unpack()
            category = KINDS.get(title.removeprefix("HearthAV — "))
            urgent = hints.get("urgency", 1) == 2
            private = any(s in body+title for s in ("private-fixture", "Minutes ", str(Path.home())))
            self.valid &= (app == "HearthAV" and category is not None and not private
                           and urgent == (category in ("major", "match")))
            now = time.monotonic()
            event = dict(kind=category, phase=self.phase, urgent=urgent, at_ms=round((now-self.start)*1000, 3),
                         accepted=self.phase != "reject", app_ok=app == "HearthAV",
                         privacy_ok=not private,
                         persistent=expiry == 0)
            self.calls.append(event)
            number = len(self.calls)
            if self.phase == "reject":
                reply.return_dbus_error("org.freedesktop.DBus.Error.Failed", "Transient test failure")
                return

            def accept():
                reply.return_value(GLib.Variant("(u)", (number,)))
                event["reply_ms"] = round((time.monotonic()-self.start)*1000, 3)
                return False

            if category == "review" and self.delay_ms:
                GLib.timeout_add(self.delay_ms, accept)
            else:
                accept()
        else:
            reply.return_value(None)


class Clock:
    def __init__(self):
        self.wall = time.time()
        self.offset = 0

    def time(self):
        return self.wall + self.offset

    def monotonic(self):
        return 36000. + self.offset


def examine(app, home, receiver):
    sys.path.insert(0, str(app))
    import scanner
    import events
    import voices
    require(scanner.HOME == home and events.STATE.is_relative_to(home) and not scanner.DESKTOP_INSTALL,
            "Wrong installation")
    async_available = "background" in inspect.signature(events.Log).parameters
    kwargs = dict(background=True) if async_available else {}
    clock = Clock()
    item = home / "private-fixture"
    item.write_bytes(b"ordinary fixture")
    sha = hashlib.sha256(item.read_bytes()).hexdigest()
    with patch.object(voices, "play") as sound, closing(events.Log(desktop=True, **kwargs)) as log, \
            patch.object(events, "time", clock):
        def match():
            log.emit("match", item, "ClamAV · Test.Inert", sha)

        receiver.start = time.monotonic()
        for phase, offset in (("reject", 0), ("immediate", 1), ("recovery", 10), ("later", 46),
                              ("repeat", 3700)):
            receiver.phase = phase
            clock.offset = offset
            match()
            if async_available:
                log.drain_notices()
        require(receiver.calls and receiver.calls[0]["phase"] == "reject", "Rejection control failed")
        clock.offset = 7400
        receiver.phase = "slow"
        before = time.monotonic()
        log.emit("review", item, "Inert review", sha)
        returned_ms = (time.monotonic()-before)*1000
        match()
        log.emit("match", item, "Inert trap", rule_id="deception.major")
        with log.lock:
            events_by_level = dict(log.db.execute("SELECT level,count(*) FROM events GROUP BY level"))
        logged_ms = (time.monotonic()-before)*1000
        if async_available:
            log.drain_notices()
        require(events_by_level == {"match": 2, "review": 1} and log.integrity()["valid"]
                and item.read_bytes() == b"ordinary fixture", "Log or contents changed")
        slow = [c for c in receiver.calls if c["phase"] == "slow"]
        if not receiver.valid or len(slow) != 3 or not all("reply_ms" in c for c in slow):
            print(json.dumps(dict(unexpected=receiver.calls)), file=sys.stderr)
        require(sorted(c["kind"] for c in slow) == ["major", "match", "review"]
                and all("reply_ms" in c for c in slow) and receiver.valid, "Unexpected notices")
        if async_available:
            require([c["phase"] for c in receiver.calls if c["phase"] != "slow"] ==
                    ["reject", "recovery", "repeat"] and sound.call_count == 5, "Unexpected cooldown")
            require(all(c["urgent"] == c["persistent"] for c in receiver.calls), "Expiry mismatch")
            end = next(c["reply_ms"] for c in slow if c["kind"] == "review")
            require(logged_ms < 250 and all(c["at_ms"] < end for c in slow if c["urgent"]),
                    "Desktop delayed urgent work")
        return dict(background=async_available, review_return_ms=round(returned_ms, 3),
                    all_logged_ms=round(logged_ms, 3), audio_calls=sound.call_count,
                    evidence=events_by_level, verified=True, notices=receiver.calls)


def verify_guest(app):
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == "hearth-storageqa"
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm"
            and [name for _, name in socket.if_nameindex()] == ["lo"]
            and all(not os.environ.get(k) for k in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_CURRENT_DESKTOP")),
            "Expected an isolated, headless disposable Fedora guest")
    require(app.is_absolute() and app.resolve(strict=True) == app and app.is_relative_to(Path.home())
            and app.stat().st_uid == os.getuid(), "Wrong application location")
    subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=app, check=True)
    run = Path("/run/user") / str(os.getuid())
    bus = run / "bus"
    require(stat.S_ISSOCK(bus.lstat().st_mode) and bus.stat().st_uid == os.getuid(), "Missing test bus")
    return run, bus


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("build", type=Path)
    args = parser.parse_args()
    app = args.build
    run, bus = verify_guest(app)
    with tempfile.TemporaryDirectory() as tmp:
        os.environ.clear()
        os.environ.update(HOME=tmp, LANG="C.UTF-8", PATH="/usr/bin:/bin",
                          XDG_RUNTIME_DIR=str(run), DBUS_SESSION_BUS_ADDRESS="unix:path="+str(bus))
        with Receiver() as receiver:
            result = examine(app, Path(tmp), receiver)
    print(json.dumps(dict(result, software=hashlib.sha256((app/"SHA256SUMS").read_bytes()).hexdigest()),
                     sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
