# SPDX-License-Identifier: GPL-2.0-only
"""Desktop setup. GTK stays on the main thread, including during downloads."""
import threading

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango

import alloy
import guard
import voices

CSS = alloy.STYLE
style = alloy.style


def label(text, css="", width=50):
    item = alloy.keep_name(Gtk.Label(label=text, xalign=0))
    item.set_line_wrap(True)
    item.set_line_wrap_mode(Pango.WrapMode.WORD if css == "title" else Pango.WrapMode.WORD_CHAR)
    item.set_max_width_chars(width)
    return style(item, css) if css else item


def column(space=10):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=space)


class Wizard:
    ui = wizard = True

    def __init__(self):
        sheet = Gtk.CssProvider()
        sheet.load_from_data(CSS)
        screen = Gdk.Screen.get_default()
        if screen is not None:
            Gtk.StyleContext.add_provider_for_screen(screen, sheet,
                                                     Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.window = Gtk.Window(title="HearthAV setup")
        self.window.set_name("setup")
        self.window.set_default_size(720, 360)
        self.window.set_position(Gtk.WindowPosition.CENTER_ALWAYS)
        self.window.connect("delete-event", self.close)
        root = column(0)
        self.window.add(root)
        try:
            self.window.set_icon_from_file(str(alloy.ICON))
        except GLib.Error:
            pass
        version = style(Gtk.Label(label=f"{guard.RELEASE} PREVIEW"), "edition")
        root.add(alloy.header("Setup", version))
        root.add(alloy.rail())
        stage = Gtk.Box(spacing=12)
        stage.set_border_width(16)
        emblem = style(alloy.shield(124), "medallion")
        emblem.set_valign(Gtk.Align.CENTER)
        stage.pack_start(emblem, False, False, 0)
        panel = style(column(0), "paper")
        self.banner = column(0)
        panel.add(self.banner)
        stage.pack_start(panel, True, True, 0)
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_overlay_scrolling(False)
        self.scroll = scroll
        scroll.set_propagate_natural_height(True)
        scroll.set_max_content_height(760)
        self.body = column(8)
        self.body.set_border_width(16)
        scroll.add(self.body)
        panel.pack_start(scroll, True, True, 0)
        root.pack_start(stage, True, True, 0)
        self.buttons = style(Gtk.Box(spacing=10), "buttons")
        root.add(self.buttons)
        self.waiting = threading.Event()
        self.answer = None
        self.pending = False
        self.progress = None
        self.code = 1
        self.busy("Checking your computer…")

    def page(self, title, section):
        self.progress = None
        for box in (self.banner, self.body, self.buttons):
            for child in box.get_children():
                box.remove(child)
        self.banner.add(alloy.caption(section))
        self.body.add(label(title, "title", 35))

    def show_page(self):
        self.scroll.get_vadjustment().set_value(0)
        self.window.show_all()
        self.buttons.set_visible(self.progress is None)
        self.fit_page()

    def fit_page(self):
        if not self.window.get_realized():
            return
        display = self.window.get_display()
        monitor = display.get_monitor_at_window(self.window.get_window()) if display else None
        height = self.window.get_child().get_preferred_height_for_width(720).natural_height
        height = max(height, 360)
        available = monitor.get_workarea().height if monitor else 0
        if available > 50:
            height = min(height, available - 50)
        self.window.resize(720, height)

    def busy(self, text):
        if not self.progress:
            self.page("Setting up HearthAV", "PROGRESS")
            self.detail = label(text)
            self.body.add(self.detail)
            self.progress = Gtk.ProgressBar()
            self.body.add(self.progress)
            alloy.activity(self.progress, True)
            self.body.add(label("Keep this window open. Downloads can take several minutes.", "sub"))
            self.show_page()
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
            self.show_page()

        GLib.idle_add(show)
        self.waiting.wait()
        return self.answer

    def step(self, text):
        print(text, flush=True)
        GLib.idle_add(self.busy, text)

    def maintenance(self):
        def draw():
            self.page("HearthAV is already installed", "MAINTENANCE")
            self.body.add(label("Close the app first. Update it, change what runs at sign-in, or remove it. "
                                "Your history and quarantined files will stay on this computer."))
            self.button("Update or change", "update", "primary")
            self.button("Remove…", "remove", "remove")
            self.button("Cancel", None)
        return self.ask(draw)

    def configure(self, name, steam, available, options, can_pin, installed, had_core, *,
                  advice=None, wall_support=None):
        def draw():
            self.page("Choose your protection", "OPTIONS")
            self.body.add(label(name + "   •   " + ("Close HearthAV before updating." if installed
                                                     else "Find HearthAV in your applications menu."), "sub"))
            if advice:
                self.body.add(label(advice, "hint"))
            full = None

            def card(group, title, description):
                choice = style(Gtk.RadioButton.new_from_widget(group), "card")
                choice.get_accessible().set_name(title)
                choice.get_accessible().set_description(description)
                text = column(4)
                text.add(label(title))
                text.add(label(description, "sub"))
                choice.add(text)
                self.body.add(choice)

                def mark(widget):
                    context = widget.get_style_context()
                    (context.add_class if widget.get_active() else context.remove_class)("selected")
                choice.connect("toggled", mark)
                mark(choice)
                return choice

            if available:
                full = card(None, "Unified protection   ·   Recommended",
                            "Checks new programs and monitors the system. Keeps firewall rules.")
                simple = card(full, "File scanner",
                              "Check files without the system service." +
                              (" This removes the core and its firewall rules." if had_core else ""))
                (full if options.unified else simple).set_active(True)
                advanced = Gtk.Expander(label="HearthWall and HearthGate")
                advanced.set_expanded(options.wall != "off" or options.gate != "off")
                advanced.connect("notify::expanded", lambda *_: GLib.idle_add(self.fit_page))
                advanced.set_sensitive(options.unified)
                full.connect("toggled", lambda choice: advanced.set_sensitive(choice.get_active()))
                choices = column(8)
                advanced.add(choices)

                def defense(title, current, modes, description):
                    row = Gtk.Box(spacing=12)
                    row.pack_start(label(title), True, True, 0)
                    menu = Gtk.ComboBoxText()
                    menu.get_accessible().set_name(title)
                    for mode, caption in modes:
                        menu.append(mode, caption)
                    menu.set_active_id(current)
                    row.pack_end(menu, False, False, 0)
                    choices.add(row)
                    choices.add(label(description, "sub"))
                    return menu

                modes = {"off": "Off", "shadow": "Observe only", "autonomous": "Automatic limits"}
                allowed, note = wall_support or (tuple(modes), None)
                # Keep a previous selection visible until the user explicitly
                # changes it. A different boot must not silently disable policy.
                visible = [(mode, caption if mode in allowed else caption + " (unavailable)")
                           for mode, caption in modes.items() if mode in allowed or mode == options.wall]
                wall = defense("HearthWall", options.wall, visible, note or
                               "Checks unusual connections on supported kernels. Limits require a confirmed "
                               "blocking profile in Network.")
                wall.set_sensitive(len(visible) > 1)
                gate = defense("HearthGate", options.gate, (("off", "Off"), ("shadow", "Observe only"),
                               ("enforce", "Check and block")),
                               "Checks programs launched directly from ~/Downloads. Subfolders and files "
                               "opened through an interpreter are outside this check.")
                self.body.add(advanced)
            elif steam:
                self.body.add(label("File scanner for SteamOS", "title"))
                self.body.add(label("Scan your home folder offline. A separate updater checks the threat list "
                                    "when you open HearthAV. Run setup again to refresh the scanner engine. "
                                    "Setup leaves the system image unchanged. System monitoring is unavailable."))
            else:
                self.body.add(label("File scanner • This installer or computer doesn’t support the unified core."))
            watch = Gtk.CheckButton(label="Check files in the background when I sign in")
            watch.set_active(options.watch)
            if full:
                full.connect("toggled", lambda choice: watch.set_active(choice.get_active()))
            profile = getattr(options, "protection", None)
            if not steam:
                self.body.add(watch)
            if profile:
                def toggle(title, value):
                    check = Gtk.CheckButton(label=title)
                    check.set_active(value)
                    self.body.add(check)
                    return check

                enhanced = toggle("Enhanced monitoring", profile.enhanced)
                self.body.add(label("More frequent file and app checks at higher sensitivity. Uses more power.", "sub"))
                inspector = toggle("Bash inspector", profile.inspector)
                inspector.set_sensitive(profile.can_inspect)
                self.body.add(label(
                    "Reviews copied commands locally and clears them during review. "
                    "Setup adds the GNOME extension on GNOME Wayland if needed."
                    if profile.can_inspect else "Requires a 64-bit Intel or AMD computer.", "sub"))
                self.body.add(label(
                    f"After two scans confirm the same signature in {profile.folder}" if profile.root else
                    "Automatic actions need an eligible Downloads folder.", "smallhead"))
                quarantine = toggle("Quarantine matching downloads", profile.quarantine)
                pause = toggle("Pause matching apps for about five seconds", profile.pause)
                if profile.root:
                    self.body.add(label("False positives are possible. Restore quarantined files in Activity.", "sub"))
                immune = toggle("HearthImmune baseline & recovery (on-demand CLI)", profile.immune_heal)
                immune.set_sensitive(profile.can_immune)
                self.body.add(label(
                    "Prepares a persistence baseline for on-demand 'hearthav immune' verification and "
                    "surgical recovery. Live background auto-healing is not active in the monitor yet."
                    if profile.can_immune else "Requires 64-bit Linux.", "sub"))

                previous = {}
                def change_watch(widget):
                    active = widget.get_active()
                    for button in (enhanced, quarantine, pause, immune):
                        if button == enhanced:
                            allowed = active
                        elif button == immune:
                            allowed = active and profile.can_immune
                        else:
                            allowed = active and bool(profile.root)
                        if not allowed:
                            previous[button] = button.get_active()
                            button.set_active(False)
                        elif button in previous:
                            button.set_active(previous.pop(button))
                        button.set_sensitive(allowed)

                watch.connect("toggled", change_watch)
                change_watch(watch)
                if full:
                    def change_edition(radio):
                        if radio.get_active():
                            inspector.set_active(previous.pop(inspector, inspector.get_active()))
                        else:
                            previous[inspector] = inspector.get_active()
                            inspector.set_active(False)
                    full.connect("toggled", change_edition)
            pin = Gtk.CheckButton(label="Add a shortcut in ~/Desktop")
            pin.set_active(options.desktop)
            if can_pin:
                self.body.add(pin)
            else:
                self.body.add(label("The optional shortcut needs an existing ~/Desktop folder you control. "
                                    "You can use the applications menu.", "sub"))
            note = ("Podman downloads the scanner. It can read and change home files for quarantine." if steam else
                    "Updates ClamAV, FreshClam and existing HearthAV GNOME extensions. "
                    "Linux may ask for your password.")
            self.body.add(label(note + " Use this preview only on a test computer you can reset.", "hint"))

            def choose():
                options.unified = bool(full and full.get_active())
                options.wall = wall.get_active_id() if options.unified else "off"
                options.gate = gate.get_active_id() if options.unified else "off"
                options.watch = watch.get_active() and not steam
                options.desktop = pin.get_active()
                if profile:
                    profile.inspector = profile.can_inspect and inspector.get_active()
                    profile.enhanced = options.watch and enhanced.get_active()
                    profile.quarantine = bool(options.watch and profile.root and quarantine.get_active())
                    profile.pause = bool(options.watch and profile.root and pause.get_active())
                    profile.immune_heal = bool(options.watch and profile.can_immune and immune.get_active())
                return True
            self.button("Update HearthAV" if installed else "Install HearthAV", choose, "primary")
            self.button("Cancel", None)
        result = self.ask(draw)
        if result:
            self.step("Checking what needs to be installed…")
        return result

    def message(self, text, action=None, error=False, attention=False, fresh_install=False):
        print(text, flush=True)

        def draw():
            remove = action == "Remove HearthAV"
            if attention:
                voices.play("incomplete")
                self.page("HearthAV is installed", "CHECK STATUS")
            elif remove:
                self.page("Remove HearthAV?", "CONFIRM REMOVAL")
            elif error:
                voices.play("test-failed" if "scanner test failed" in text.lower() else "incomplete")
                self.page("Setup couldn’t finish", "ERROR")
            elif action == "Open HearthAV":
                voices.play("install-ready" if fresh_install else "setup-ready")
                self.page("HearthAV is ready", "COMPLETE")
            else:
                self.page("HearthAV was removed", "COMPLETE")
            self.body.add(label(text.removeprefix("Setup stopped. ")))
            if action:
                self.button(action, True, "danger" if remove else "primary")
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
    # Dismiss the wizard immediately, even if the installation chime is still playing.
    wizard.window.destroy()
    return wizard.code
