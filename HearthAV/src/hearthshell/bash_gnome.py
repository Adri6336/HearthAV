# SPDX-License-Identifier: GPL-2.0-only
"""Per-user GNOME Shell bridge for sessions without data control."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import zipfile

from gi.repository import Gio, GLib

import guard
from hearthshell_sandbox import MAX_PASTE_BYTES, PRIVATE_TARGETS

UUID = "bash-inspector@hearthav.local"
VERSION = 4
BUS = "org.hearthav.BashInspector.Gnome"
_HERE = Path(__file__).resolve().parent
HERE = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE


def directory():
    xdg = os.environ.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg.startswith("/") else Path.home() / ".local/share"
    return base / "gnome-shell/extensions" / UUID


def installed():
    return (directory() / "metadata.json").is_file()


def gnome_wayland():
    desktops = os.environ.get("XDG_CURRENT_DESKTOP", "").lower().split(":")
    return ("gnome" in desktops and
            (os.environ.get("XDG_SESSION_TYPE") == "wayland" or bool(os.getenv("WAYLAND_DISPLAY"))))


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
    if version >= 45:
        versions = ["45", "46", "47", "48", "49"]
        if str(version) not in versions:
            versions.append(str(version))
    else:
        versions = [str(version)]
    metadata = {"uuid": UUID, "name": "HearthAV Bash inspector",
                "description": "Review copied commands while the Bash inspector is enabled in HearthAV.",
                "shell-version": versions, "version": VERSION}
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("metadata.json", json.dumps(metadata))
        archive.writestr("extension.js", script)


def shell_version():
    try:
        version = subprocess.check_output(["/usr/bin/gnome-shell", "--version"], timeout=5,
                                          stderr=subprocess.DEVNULL, text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Check that GNOME Shell is installed and responds to a version check.") from exc
    match = re.search(r"\b\d+\b", version)
    if not match:
        raise ValueError("Couldn’t identify the GNOME Shell version. Check your desktop installation.")
    major = int(match.group())
    if major < 42:
        raise ValueError("The extension needs GNOME Shell 42 or later.")
    return major


def _existing(target, preview):
    if {p.name for p in target.iterdir()} != {"extension.js", "metadata.json"}:
        raise ValueError("Unexpected GNOME extension files. Review this copy in Extensions.")
    files = {}
    for name in ("extension.js", "metadata.json"):
        path = target / name
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o002 or mode & 0o020 and not guard.personal_group(info.st_gid):
            raise ValueError("Check permissions on the GNOME extension files.")
        files[name] = guard.read_file(path, 256 * 1024, os.getuid(), mode)
    meta = json.loads(files["metadata.json"])
    marker = f"const PREVIEW = {json.dumps(preview)};".encode()
    if (not isinstance(meta, dict) or meta.get("uuid") != UUID
            or meta.get("name") != "HearthAV Bash inspector"
            or type(meta.get("version")) is not int or not 1 <= meta["version"] <= VERSION
            or marker not in files["extension.js"].splitlines()):
        raise ValueError("This GNOME extension is newer or belongs to another installation. Review it in Extensions.")
    return files


def _replace(target, archive, preview):
    """Stage both files alongside the original. Keep its directory and Shell settings."""
    previous = _existing(target, preview)
    with zipfile.ZipFile(archive) as packaged:
        desired = {name: packaged.read(name) for name in previous}
    if desired == previous:
        return False
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".hearthav-") as stage:
        folder = Path(stage)
        for name, data in desired.items():
            (folder / name).write_bytes(data)
            (folder / name).chmod(0o600)
        (folder / "old-extension.js").write_bytes(previous["extension.js"])
        guard.check_folder(target)
        if _existing(target, preview) != previous:
            raise ValueError("The GNOME extension changed during setup. Try again.")
        # Publish the version last. If this fails, restore the previous script.
        os.replace(folder / "extension.js", target / "extension.js")
        try:
            os.replace(folder / "metadata.json", target / "metadata.json")
        except BaseException:
            os.replace(folder / "old-extension.js", target / "extension.js")
            raise
    return True


def _enable():
    """Queue this UUID even before Shell discovers a new extension at login."""
    source = Gio.SettingsSchemaSource.get_default()
    schema = source.lookup("org.gnome.shell", True) if source else None
    if not schema:
        return False
    settings = Gio.Settings.new_full(schema, None, None)
    if settings.get_boolean("disable-user-extensions"):
        return False
    enabled = list(settings.get_strv("enabled-extensions"))
    disabled = list(settings.get_strv("disabled-extensions"))
    if UUID in enabled and UUID not in disabled:
        return True
    settings.delay()
    if UUID in disabled and not settings.set_strv("disabled-extensions", [v for v in disabled if v != UUID]):
        return False
    if UUID not in enabled and not settings.set_strv("enabled-extensions", [*enabled, UUID]):
        settings.revert()
        return False
    settings.apply()
    Gio.Settings.sync()
    return (UUID in settings.get_strv("enabled-extensions")
            and UUID not in settings.get_strv("disabled-extensions"))


def refresh(*, preview, enable=False, add=False):
    """Refresh an existing installation, adding one only for a selected GNOME session."""
    target = directory()
    existing = os.path.lexists(target)
    if not existing and not add:
        return "", False
    guard.check_folder(target)
    major = shell_version()
    with tempfile.TemporaryDirectory() as folder:
        archive = Path(folder) / (UUID + ".shell-extension.zip")
        bundle(archive, major, preview)
        if existing:
            changed = _replace(target, archive, preview)
        else:
            try:
                result = subprocess.run(["/usr/bin/gnome-extensions", "install", str(archive)],
                                        capture_output=True, timeout=15)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ValueError("Check that gnome-extensions is installed and responding, then retry.") from exc
            if result.returncode:
                raise ValueError("Couldn’t install the Bash inspector extension. Check GNOME Extensions.")
            changed = True
    status = "updated" if existing and changed else "installed" if changed else "current"
    note = f"GNOME extension v{VERSION} {status}."
    if enable:
        try:
            active = _enable()
        except GLib.Error:
            active = False
        if not active:
            return note + " Turn on HearthAV Bash inspector in GNOME Extensions after signing back in.", True
    if changed:
        note += " Sign out and back in for GNOME to load it."
    return note, False


def _disable():
    """Remove this UUID from enabled user extensions in GSettings if present."""
    source = Gio.SettingsSchemaSource.get_default()
    schema = source.lookup("org.gnome.shell", True) if source else None
    if not schema:
        return False
    settings = Gio.Settings.new_full(schema, None, None)
    enabled = list(settings.get_strv("enabled-extensions"))
    if UUID not in enabled:
        return True
    settings.set_strv("enabled-extensions", [v for v in enabled if v != UUID])
    Gio.Settings.sync()
    return UUID not in settings.get_strv("enabled-extensions")


def remove(*, preview=True):
    """Safely remove an authentic HearthAV GNOME Shell extension matching this edition."""
    target = directory()
    if not os.path.lexists(target):
        return False
    guard.check_folder(target)
    _existing(target, preview)
    try:
        _disable()
    except GLib.Error:
        pass
    for name in ("metadata.json", "extension.js"):
        path = target / name
        if os.path.lexists(path):
            path.unlink()
    target.rmdir()
    return True


def install():
    preview = HERE == Path.home() / ".local/share/hearthav-desktop"
    if not preview and HERE != Path("/usr/lib/hearthav"):
        raise ValueError("Install the desktop app before setting up the GNOME extension.")
    return refresh(preview=preview, add=True, enable=True)[0]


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
