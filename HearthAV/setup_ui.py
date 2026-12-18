# SPDX-License-Identifier: GPL-2.0-only
"""Desktop setup. GTK stays on the main thread, including during downloads."""
from pathlib import Path
import threading

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk, Pango

CSS = b"""
#setup { background: #faf8f6; color: #302b38; }
#setup label { font-family: Cantarell, Sans; color: #302b38; font-size: 11pt; }
#setup .brand { background: #292332; padding: 16px 24px; }
#setup .brand label { color: #fff9f5; font-weight: bold; font-size: 15pt; }
#setup .brand label.version { color: #ffc7a5; font-size: 10pt; }
#setup label.title { font-size: 17pt; font-weight: bold; }
#setup .sub { color: #635b69; font-size: 10pt; }
#setup .hint { background: #f6ede5; padding: 10px 12px; border-radius: 8px; }
#setup .card { background: #ffffff; border: 1px solid #dcd6db; border-radius: 10px; padding: 12px; }
#setup .selected { background: #fff5ed; border-color: #cc6340; }
#setup .card label { font-weight: bold; }
#setup .card label.sub { font-weight: normal; }
#setup button { background: #fff; padding: 7px 15px; border: 1px solid #dad4da; border-radius: 8px;
 box-shadow: none; text-shadow: none; }
#setup button:hover { background: #f4eeea; }
#setup button.primary { background: #ff995d; border-color: #f89a62; }
#setup button.primary:hover { background: #ffac77; }
#setup button.primary label { font-weight: bold; color: #2c2030; }
#setup button.remove label { color: #a2303d; }
#setup progressbar progress { background: #dc6435; }
"""


def style(widget, name):
    widget.get_style_context().add_class(name)
    return widget


def label(text, css="", width=50):
    item = Gtk.Label(label=text, xalign=0)
    item.set_line_wrap(True)
    item.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    item.set_max_width_chars(width)
    return style(item, css) if css else item


def column(space=10):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=space)


class Wizard:
    ui = wizard = True

    def __init__(self):
        sheet = Gtk.CssProvider()
        sheet.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), sheet,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.window = Gtk.Window(title="HearthAV setup")
        self.window.set_name("setup")
        self.window.set_default_size(540, 340)
        self.window.set_position(Gtk.WindowPosition.CENTER_ALWAYS)
        self.window.connect("delete-event", self.close)
        root = column(0)
        self.window.add(root)
        brand = style(Gtk.Box(spacing=12), "brand")
        try:
            icon = GdkPixbuf.Pixbuf.new_from_file_at_scale(
                str(Path(__file__).parent/"system/hearthav.svg"), 36, 40, True)
            self.window.set_icon(icon)
            brand.add(Gtk.Image.new_from_pixbuf(icon))
        except GLib.Error:
            pass
        brand.add(label("HearthAV"))
        brand.pack_end(label("4.1  •  Preview", "version"), False, False, 0)
        root.add(brand)
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_propagate_natural_height(True)
        scroll.set_max_content_height(540)
        self.body = column(12)
        self.body.set_border_width(22)
        scroll.add(self.body)
        root.pack_start(scroll, True, True, 0)
        self.buttons = Gtk.Box(spacing=10)
        self.buttons.set_border_width(16)
        root.add(self.buttons)
        self.waiting = threading.Event()
        self.answer = None
        self.pending = False
        self.progress = None
        self.code = 1
        self.busy("Checking your computer…")
        GLib.timeout_add(100, self.pulse)

    def pulse(self):
        if self.progress:
            self.progress.pulse()
        return True

    def page(self, title):
        self.progress = None
        self.height = 350
        for box in (self.body, self.buttons):
            for child in box.get_children():
                box.remove(child)
        self.body.add(label(title, "title", 35))

    def busy(self, text):
        if not self.progress:
            self.page("Setting up HearthAV")
            self.detail = label(text)
            self.body.add(self.detail)
            self.progress = Gtk.ProgressBar()
            self.body.add(self.progress)
            self.body.add(label("Keep this window open. Downloads can take several minutes.", "sub"))
            self.window.show_all()
        self.detail.set_text(text)

    def close(self, *_):
        if self.pending:
            self.reply(None)
        return True

    def reply(self, value):
        if self.pending:
            self.pending = False
            self.answer = value
            self.buttons.set_sensitive(False)
            self.waiting.set()

    def button(self, text, value, css=""):
        button = Gtk.Button(label=text)
        if css:
            style(button, css)
        button.connect("clicked", lambda *_: self.reply(value() if callable(value) else value))
        self.buttons.pack_end(button, False, False, 0)
        return button

    def ask(self, draw):
        self.waiting.clear()

        def show():
            draw()
            self.pending = True
            self.buttons.set_sensitive(True)
            self.window.show_all()
            display = self.window.get_display()
            monitor = display.get_monitor_at_window(self.window.get_window())
            limit = monitor.get_workarea().height - 50 if monitor else self.height
            self.window.resize(560, min(self.height, limit))

        GLib.idle_add(show)
        self.waiting.wait()
        return self.answer

    def step(self, text):
        print(text, flush=True)
        GLib.idle_add(self.busy, text)

    def maintenance(self):
        def draw():
            self.page("HearthAV is already installed")
            self.body.add(label("Close the app first. Update it, change what runs at sign-in, or remove it. "
                                "Your history and quarantined files will stay on this computer."))
            self.button("Update or change", "update", "primary")
            self.button("Remove…", "remove", "remove")
            self.button("Cancel", None)
        return self.ask(draw)

    def configure(self, name, steam, available, options, can_pin, installed, had_core):
        def draw():
            self.page("Choose your protection")
            self.height = (600 if available else 465) + (35 if can_pin else 0)
            self.body.add(label(name + "   •   " + ("Close HearthAV before updating." if installed
                                                     else "Find HearthAV in your applications menu."), "sub"))
            full = None

            def card(group, title, description):
                box = style(column(4), "card")
                choice = Gtk.RadioButton.new_with_label_from_widget(group, title)
                box.add(choice)
                detail = label(description, "sub")
                detail.set_margin_start(24)
                box.add(detail)
                self.body.add(box)

                def mark(widget):
                    context = box.get_style_context()
                    (context.add_class if widget.get_active() else context.remove_class)("selected")
                choice.connect("toggled", mark)
                mark(choice)
                return choice

            if available:
                full = card(None, "Unified protection   ·   Recommended",
                            "Adds system monitoring and extra checks for new programs. "
                            "What it can watch depends on your version of Linux. "
                            "Setup won’t turn on firewall blocking.")
                simple = card(full, "File scanner",
                              "Check files for known threats without system monitoring." +
                              (" This removes the core and its firewall rules." if had_core else ""))
                (full if options.unified else simple).set_active(True)
            elif steam:
                self.body.add(label("File scanner for SteamOS", "title"))
                self.body.add(label("Scan files in your home folder. The scanner runs offline in a separate "
                                    "environment and checks for updates when opened. Your SteamOS installation "
                                    "stays read-only. System monitoring is unavailable."))
            else:
                self.body.add(label("File scanner • This installer or computer doesn’t support the unified core."))
            watch = Gtk.CheckButton(label="Check files in the background when I sign in")
            watch.set_active(options.watch)
            if full:
                full.connect("toggled", lambda choice: watch.set_active(choice.get_active()))
            if not steam:
                self.body.add(watch)
            pin = Gtk.CheckButton(label="Add a shortcut to my desktop")
            pin.set_active(options.desktop)
            if can_pin:
                self.body.add(pin)
            note = ("Podman downloads the scanner. It can read and change home files for quarantine." if steam else
                    "Includes automatic threat updates. Linux may ask for your password to install software.")
            self.body.add(label(note + " Use this unsigned preview only on a test computer you can reset.", "hint"))

            def choose():
                options.unified = bool(full and full.get_active())
                options.watch = watch.get_active() and not steam
                options.desktop = pin.get_active()
                return True
            self.button("Update HearthAV" if installed else "Install HearthAV", choose, "primary")
            self.button("Cancel", None)
        result = self.ask(draw)
        if result:
            self.step("Checking what needs to be installed…")
        return result

    def message(self, text, action=None, error=False):
        print(text, flush=True)

        def draw():
            remove = action == "Remove HearthAV"
            self.page("Remove HearthAV?" if remove else "Setup couldn’t finish" if error else
                      "HearthAV is ready" if action else "HearthAV was removed")
            self.body.add(label(text.removeprefix("Setup stopped. ")))
            if action:
                self.button(action, True, "remove" if remove else "primary")
            self.button("Cancel" if remove else "Close", None)
        return self.ask(draw)


def launch(execute, args):
    wizard = Wizard()

    def work():
        try:
            wizard.code = execute(wizard, args)
        finally:
            GLib.idle_add(Gtk.main_quit)

    threading.Thread(target=work, daemon=True).start()
    Gtk.main()
    return wizard.code
