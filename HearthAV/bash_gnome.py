# SPDX-License-Identifier: GPL-2.0-only
"""User-installed GNOME Shell bridge for sessions without data control."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import zipfile

from gi.repository import Gio, GLib

from hearthshell_sandbox import MAX_PASTE_BYTES

UUID = "bash-inspector@hearthav.local"
BUS = "org.hearthav.BashInspector.Gnome"
HERE = Path(__file__).resolve().parent


def installed():
    return (Path(GLib.get_user_data_dir()) / "gnome-shell/extensions" / UUID / "metadata.json").is_file()


def bundle(target, version, preview):
    """GNOME 45 switched extensions from legacy imports to ES modules."""
    source = HERE / "bash-extension.js"
    if not source.exists():
        source = HERE / "system" / source.name
    script = source.read_text()
    if version >= 45:
        imports = "".join(f"import {name} from 'gi://{name}';\n" for name in ("Gio", "GLib", "Meta", "St"))
        imports += "import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';\n"
        script = imports + script.replace("class InspectorExtension",
                                          "export default class InspectorExtension extends Extension")
    else:
        script = ("const {Gio, GLib, Meta, St} = imports.gi;\n" + script +
                  "\nfunction init() { return new InspectorExtension(); }\n")
    script = script.replace("const PREVIEW = false;", f"const PREVIEW = {json.dumps(preview)};")
    metadata = {"uuid": UUID, "name": "HearthAV Bash inspector",
                "description": "Review copied commands while the Bash inspector is enabled in HearthAV.",
                "shell-version": [str(version)], "version": 3}
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("metadata.json", json.dumps(metadata))
        archive.writestr("extension.js", script)


def install():
    """A separate, explicit user action is required for GNOME integration."""
    preview = HERE == Path.home() / ".local/share/hearthav-desktop"
    if not preview and HERE != Path("/usr/lib/hearthav"):
        raise ValueError("Install the desktop app before setting up the GNOME extension.")
    try:
        version = subprocess.check_output(["/usr/bin/gnome-shell", "--version"], timeout=5, text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Check that GNOME Shell is installed and responds to a version check.") from exc
    match = re.search(r"\b\d+\b", version)
    if not match:
        raise ValueError("Couldn’t identify the GNOME Shell version. Check your desktop installation.")
    major = int(match.group())
    if major < 42:
        raise ValueError("The extension needs GNOME Shell 42 or later.")
    with tempfile.TemporaryDirectory() as folder:
        archive = Path(folder) / (UUID + ".shell-extension.zip")
        bundle(archive, major, preview)
        try:
            result = subprocess.run(["/usr/bin/gnome-extensions", "install", str(archive)],
                                    capture_output=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("Check that gnome-extensions is installed and responding, then retry.") from exc
    if result.returncode:
        return "Check Extensions for HearthAV Bash inspector. Remove any older copy before reinstalling."
    return "Sign out and back in, then turn on HearthAV Bash inspector in the GNOME Extensions app."


class Clipboard:
    """A child of the extension. Only private pipes carry clipboard data."""
    def __init__(self):
        if not all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0, 1)):
            raise ValueError("Start the GNOME bridge from the extension.")
        self.input = Gio.DataInputStream.new(Gio.UnixInputStream.new(0, False))
        self.output = Gio.UnixOutputStream.new(1, False)
        self.cancel = Gio.Cancellable()
        self.serial = 0
        self.sending = False
        self.queued = None
        self.value = self.pending = None
        self.bus = None

    def subscribe(self, changed, lost):
        from bash_inspector import PRIVATE_TARGETS
        self.changed, self.lost = changed, lost
        self.receive()
        self.send(["ready", sorted(PRIVATE_TARGETS), MAX_PASTE_BYTES])

    def send(self, message):
        # Gio permits one outstanding operation per output stream. A newer
        # selection can arrive before the previous write callback runs.
        if self.sending:
            self.queued = message
            return
        self.sending = True
        data = (json.dumps(message, ensure_ascii=False) + "\n").encode()
        try:
            self.output.write_all_async(data, GLib.PRIORITY_DEFAULT, self.cancel, self.sent)
        except GLib.Error:
            self.disconnected()

    def sent(self, stream, result):
        self.sending = False
        try:
            stream.write_all_finish(result)
        except GLib.Error:
            self.disconnected()
            return
        message, self.queued = self.queued, None
        if message and not self.cancel.is_cancelled():
            self.send(message)

    def disconnected(self):
        if not self.cancel.is_cancelled():
            self.close()
            self.lost()

    def receive(self):
        self.input.read_line_async(GLib.PRIORITY_DEFAULT, self.cancel, self.received)

    def received(self, stream, result):
        try:
            line, _ = stream.read_line_finish_utf8(result)
            if self.cancel.is_cancelled():
                return
            if line is None:
                raise EOFError
            self.event(*json.loads(line))
        except (GLib.Error, EOFError, TypeError, ValueError):
            self.disconnected()
            return
        if not self.cancel.is_cancelled():
            self.receive()

    def event(self, serial, value, ack=False):
        if serial == 0:
            # A presence flag for the console. No bus methods or clipboard data.
            if not self.bus:
                self.bus = Gio.bus_own_name(Gio.BusType.SESSION, BUS, Gio.BusNameOwnerFlags.NONE,
                                            None, None, None)
            return
        if serial < self.serial:
            return
        self.serial = serial
        self.value = value
        pending = self.revoke()
        # An acknowledgment after the deadline is still our own write.
        if not ack:
            self.changed()
        elif pending:
            text, done, _, waiting = pending
            done(value == text)
            if waiting:
                waiting(value)
        # Do not retain ordinary text after the synchronous detection callback.
        if value:
            self.value = None

    def read(self, private, done):
        if self.pending:
            # Only the newest decision can authorize a restore.
            self.pending = (*self.pending[:3], done)
        else:
            done(self.value)

    def write(self, text, done):
        self.revoke()
        self.pending = text, done, GLib.timeout_add(2500, self.expired), None
        self.send(["write", self.serial, text])

    def revoke(self):
        pending, self.pending = self.pending, None
        self.queued = None
        if pending:
            GLib.source_remove(pending[2])
        return pending

    def expired(self):
        _, done, _, waiting = self.pending
        self.pending = self.queued = self.value = None
        done(False)
        if waiting:
            waiting(None)
        return False

    def close(self):
        self.cancel.cancel()
        self.revoke()
        self.value = None
        if self.bus:
            Gio.bus_unown_name(self.bus)
            self.bus = None
