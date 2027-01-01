#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated HearthAV Rescue LUKS unlock dialog. Runs on a private X11 server separate from the UI."""
from contextlib import suppress
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import threading

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import alloy

EXTRA = b"""
#hearth .unlock-card {
 padding: 24px 28px;
}
#hearth entry.passphrase {
 font-size: 13pt;
 padding: 10px 12px;
 min-height: 28px;
 border: 2px solid #5a4f63;
 border-radius: 4px;
}
#hearth entry.passphrase:focus {
 border-color: @hearth_copper;
}
#hearth .caps-warn {
 color: @hearth_ochre;
 background: @hearth_attention;
 border: 1px solid #af6317;
 border-radius: 4px;
 padding: 6px 10px;
 font-weight: bold;
}
#hearth .error-box {
 color: #92251c;
 background: @hearth_hazard;
 border: 1px solid @hearth_crimson;
 border-radius: 4px;
 padding: 8px 12px;
 font-weight: bold;
}
"""

DEVICE_RE = re.compile(r"/dev/(?:mapper/hearthav-[0-9a-f]{24}|(?:sd|vd|xvd)[a-z]+[1-9][0-9]*|(?:nvme[0-9]+n|mmcblk)[0-9]+p[1-9][0-9]*)")
MAPPER_RE = re.compile(r"hearthav-[0-9a-f]{24}")
MAX_TRIES = 3


def _wipe(buf):
    for i in range(len(buf)):
        buf[i] = 0


def write_status_file(status_path, code):
    """Atomically write the unlock exit code (0=unlocked, 1=cancelled, 2=wrong passphrase) as 0600."""
    target = Path(status_path)
    parent = target.parent
    pst = parent.lstat()
    if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.geteuid() or (pst.st_mode & 0o022):
        raise OSError("Unsafe unlock status directory")
    if os.path.islink(target):
        raise OSError("Refusing symlink unlock status file")
    tmp = parent / f".{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    payload = f"{int(code)}\n".encode("ascii")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        sent = 0
        while sent < len(view):
            n = os.write(fd, view[sent:])
            if n <= 0:
                raise OSError("Short status write")
            sent += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, target)
    except BaseException:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
        with suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def unlock_attempt(cryptsetup_bin, device, mapper_name, passphrase_bytes):
    """Run read-only cryptsetup open reading raw key bytes over an anonymous pipe."""
    buf = bytearray(passphrase_bytes)
    try:
        proc = subprocess.run(
            [cryptsetup_bin, "open", "--type", "luks", "--readonly",
             "--disable-external-tokens", "--key-file", "-", device, mapper_name],
            input=bytes(buf),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=None,
            cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/"},
            timeout=60,
            check=False,
        )
        return proc.returncode
    finally:
        _wipe(buf)


def _monitor_geometry(display=None, screen=None):
    """Return (x, y, width, height) for the primary monitor on bare WM-less Xorg :1."""
    if display is not None:
        mon = None
        with suppress(AttributeError, TypeError):
            mon = display.get_primary_monitor()
        if mon is None:
            with suppress(AttributeError, TypeError):
                if display.get_n_monitors() > 0:
                    mon = display.get_monitor(0)
        if mon is not None:
            with suppress(AttributeError, TypeError):
                geo = mon.get_geometry()
                if geo.width > 0 and geo.height > 0:
                    return int(geo.x), int(geo.y), int(geo.width), int(geo.height)
    if screen is not None:
        with suppress(AttributeError, TypeError):
            w, h = int(screen.get_width()), int(screen.get_height())
            if w > 0 and h > 0:
                return 0, 0, w, h
    return 0, 0, 1280, 720


class UnlockDialog:
    def __init__(self, cryptsetup_bin, device, mapper_name, display_name=""):
        self.cryptsetup_bin = cryptsetup_bin
        self.device = device
        self.mapper_name = mapper_name
        self.display_name = display_name or device
        self.tries_left = MAX_TRIES
        self.busy = False
        self.code = 1

        screen = Gdk.Screen.get_default()
        if screen is None:
            raise RuntimeError("No X11 display available for unlock dialog")
        provider = Gtk.CssProvider()
        provider.load_from_data(alloy.STYLE + EXTRA)
        Gtk.StyleContext.add_provider_for_screen(
            screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        self.win = Gtk.Window(title="HearthAV Rescue — Disk Unlock")
        self.win.set_name("hearth")
        self.win.set_decorated(False)
        self.win.set_position(Gtk.WindowPosition.NONE)
        self.win.set_accept_focus(True)
        self.win.set_focus_on_map(True)
        self.win.connect("delete-event", self.cancel)
        self.win.connect("key-press-event", self.on_key)
        self.win.connect("map-event", self._on_map)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.win.add(root)

        badge = alloy.style(Gtk.Label(label="READ-ONLY   /   DISK UNLOCK", xalign=1), "edition")
        root.pack_start(alloy.header("Rescue", badge), False, False, 0)
        root.pack_start(alloy.rail(), False, False, 0)

        center = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        center.set_valign(Gtk.Align.CENTER)
        center.set_halign(Gtk.Align.CENTER)
        center.set_border_width(24)
        root.pack_start(center, True, True, 0)

        panel = alloy.style(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0), "panel")
        panel.set_size_request(560, -1)
        panel.pack_start(alloy.caption("LUKS VOLUME UNLOCK"), False, False, 0)

        body = alloy.style(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14), "unlock-card")
        panel.pack_start(body, True, True, 0)

        bezel = alloy.style(Gtk.Box(spacing=0), "bezel")
        hero = alloy.style(Gtk.Box(spacing=14), "screen")
        bezel.pack_start(hero, True, True, 0)
        hero.pack_start(alloy.shield(96), False, False, 0)
        hero_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, border_width=10)
        hero_text.set_valign(Gtk.Align.CENTER)
        heading = alloy.style(Gtk.Label(label="Unlock encrypted Linux disk", xalign=0), "heading")
        vol = alloy.style(Gtk.Label(label=f"Volume  ·  {self.display_name}  ·  Read-only access", xalign=0), "measure")
        alloy.style(vol, "glow")
        hero_text.pack_start(heading, False, False, 0)
        hero_text.pack_start(vol, False, False, 0)
        hero.pack_start(hero_text, True, True, 0)
        body.pack_start(bezel, False, False, 0)

        intro = Gtk.Label(
            label="Enter your disk encryption passphrase to open this drive read-only for scanning. "
                  "Your passphrase stays in memory only and is never saved or sent to the scanner.",
            xalign=0,
        )
        intro.set_line_wrap(True)
        intro.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        intro.set_max_width_chars(58)
        body.pack_start(intro, False, False, 0)

        field_label = alloy.style(Gtk.Label(label="Disk passphrase", xalign=0), "smallhead")
        body.pack_start(field_label, False, False, 0)

        self.entry = alloy.style(Gtk.Entry(), "passphrase")
        self.entry.set_visibility(False)
        self.entry.set_invisible_char("●")
        self.entry.set_placeholder_text("Enter LUKS passphrase…")
        self.entry.get_accessible().set_name("Disk encryption passphrase")
        self.entry.connect("activate", self.submit)
        body.pack_start(self.entry, False, False, 0)

        options_row = Gtk.Box(spacing=12)
        self.show_toggle = Gtk.CheckButton(label="Show passphrase")
        self.show_toggle.connect("toggled", lambda cb: self.entry.set_visibility(cb.get_active()))
        options_row.pack_start(self.show_toggle, False, False, 0)
        layout_hint = alloy.style(Gtk.Label(label="US keyboard layout  ·  Esc to cancel", xalign=1), "muted")
        options_row.pack_end(layout_hint, False, False, 0)
        body.pack_start(options_row, False, False, 0)

        self.caps_warn = alloy.style(Gtk.Label(label="Caps Lock is ON", xalign=0), "caps-warn")
        self.caps_warn.set_no_show_all(True)
        body.pack_start(self.caps_warn, False, False, 0)

        self.error_label = alloy.style(Gtk.Label(label="", xalign=0), "error-box")
        self.error_label.set_line_wrap(True)
        self.error_label.set_no_show_all(True)
        body.pack_start(self.error_label, False, False, 0)

        self.progress = Gtk.ProgressBar()
        self.progress.set_show_text(True)
        self.progress.set_no_show_all(True)
        body.pack_start(self.progress, False, False, 0)

        actions = Gtk.Box(spacing=10)
        self.cancel_btn = Gtk.Button(label="Cancel")
        self.cancel_btn.connect("clicked", self.cancel)
        self.unlock_btn = alloy.style(Gtk.Button(label="Unlock and scan"), "primary")
        self.unlock_btn.connect("clicked", self.submit)
        actions.pack_end(self.unlock_btn, False, False, 0)
        actions.pack_end(self.cancel_btn, False, False, 0)
        body.pack_start(actions, False, False, 0)

        center.pack_start(panel, False, False, 0)
        root.pack_start(alloy.rail(), False, False, 0)
        footer = alloy.style(Gtk.Box(spacing=10), "footer")
        footer.pack_start(Gtk.Label(label="HearthAV Rescue  ·  Isolated unlock prompt  ·  No network access", xalign=0), True, True, 0)
        root.pack_start(footer, False, False, 0)

        display = self.win.get_display()
        keymap = Gdk.Keymap.get_for_display(display) if display is not None else None
        if keymap is not None:
            keymap.connect("state-changed", self.update_caps)
        # Bare Xorg :1 intentionally runs without a WM (avoiding root WM keybinding/menu
        # escapes), where fullscreen() alone is a no-op. Size and position explicitly to the
        # primary monitor geometry and grab keyboard focus once mapped.
        x, y, width, height = _monitor_geometry(display, screen)
        self.win.set_default_size(width, height)
        self.win.resize(width, height)
        self.win.move(x, y)
        self.win.fullscreen()
        self.win.show_all()
        self.update_caps()
        self.entry.grab_focus()

    def _grab_keyboard(self):
        gdk_win = self.win.get_window()
        display = self.win.get_display()
        if gdk_win is None or display is None:
            return False
        with suppress(AttributeError, TypeError):
            seat = display.get_default_seat()
            if seat is not None:
                seat.grab(gdk_win, Gdk.SeatCapabilities.KEYBOARD, True, None, None, None)
                return True
        return False

    def _release_keyboard(self):
        display = self.win.get_display()
        if display is None:
            return
        with suppress(AttributeError, TypeError):
            seat = display.get_default_seat()
            if seat is not None:
                seat.ungrab()

    def _ensure_focus(self):
        self.win.present()
        self._grab_keyboard()
        self.entry.grab_focus()
        return False

    def _on_map(self, *_):
        display = self.win.get_display()
        screen = self.win.get_screen()
        x, y, width, height = _monitor_geometry(display, screen)
        self.win.move(x, y)
        self.win.resize(width, height)
        self._ensure_focus()
        GLib.idle_add(self._ensure_focus)
        return False

    def update_caps(self, *_):
        display = self.win.get_display()
        keymap = Gdk.Keymap.get_for_display(display) if display is not None else None
        if keymap is not None:
            self.caps_warn.set_visible(bool(keymap.get_caps_lock_state()))

    def on_key(self, _, event):
        if event.keyval == Gdk.KEY_Escape and not self.busy:
            self.cancel()
            return True
        return False

    def cancel(self, *_):
        if not self.busy:
            self.code = 1
            self._release_keyboard()
            Gtk.main_quit()
        return True

    def submit(self, *_):
        if self.busy:
            return
        text = self.entry.get_text()
        if not text:
            self.error_label.set_text("Please enter your disk passphrase.")
            self.error_label.show()
            self.entry.grab_focus()
            return
        passphrase = text.encode("utf-8")
        self.entry.set_text("")
        self.busy = True
        self.error_label.hide()
        self.entry.set_sensitive(False)
        self.unlock_btn.set_sensitive(False)
        self.cancel_btn.set_sensitive(False)
        self.show_toggle.set_sensitive(False)
        self.progress.set_text("Verifying passphrase…")
        self.progress.show()
        alloy.activity(self.progress, True)

        def work():
            try:
                rc = unlock_attempt(self.cryptsetup_bin, self.device, self.mapper_name, passphrase)
            except (OSError, subprocess.SubprocessError):
                rc = 2
            # Deliver completion even when the progress animation never idles.
            GLib.idle_add(self.done, rc, priority=GLib.PRIORITY_DEFAULT)

        try:
            threading.Thread(target=work, daemon=True).start()
        except (OSError, RuntimeError):
            self.done(2)

    def done(self, rc):
        self.busy = False
        alloy.activity(self.progress, False)
        self.progress.hide()
        if rc == 0:
            self.code = 0
            self._release_keyboard()
            Gtk.main_quit()
            return False
        self.tries_left -= 1
        if self.tries_left <= 0:
            self.code = 2
            self._release_keyboard()
            Gtk.main_quit()
            return False
        noun = "attempt" if self.tries_left == 1 else "attempts"
        self.error_label.set_text(f"Passphrase did not match. {self.tries_left} {noun} remaining.")
        self.error_label.show()
        self.entry.set_sensitive(True)
        self.unlock_btn.set_sensitive(True)
        self.cancel_btn.set_sensitive(True)
        self.show_toggle.set_sensitive(True)
        self.entry.grab_focus()
        return False


def _parse_args(argv):
    status_file = None
    positional = []
    i = 0
    while i < len(argv):
        if argv[i] == "--status-file":
            if i + 1 >= len(argv) or status_file is not None:
                return None
            status_file = Path(argv[i + 1])
            i += 2
        elif argv[i].startswith("--status-file="):
            if status_file is not None:
                return None
            status_file = Path(argv[i].split("=", 1)[1])
            i += 1
        else:
            positional.append(argv[i])
            i += 1
    if len(positional) not in (3, 4):
        return None
    cryptsetup_bin, device, mapper_name = positional[:3]
    display_name = positional[3] if len(positional) == 4 else device
    return cryptsetup_bin, device, mapper_name, display_name, status_file


def main(argv):
    parsed = _parse_args(argv)
    if parsed is None:
        return 2
    cryptsetup_bin, device, mapper_name, display_name, status_file = parsed
    if cryptsetup_bin not in ("/usr/sbin/cryptsetup", "/sbin/cryptsetup"):
        return 2
    if not DEVICE_RE.fullmatch(device) or not MAPPER_RE.fullmatch(mapper_name):
        return 2
    dialog = UnlockDialog(cryptsetup_bin, device, mapper_name, display_name)
    try:
        Gtk.main()
    finally:
        with suppress(Exception):
            dialog._release_keyboard()
        if status_file is not None:
            with suppress(OSError):
                write_status_file(status_file, dialog.code)
    return dialog.code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
