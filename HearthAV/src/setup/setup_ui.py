# SPDX-License-Identifier: GPL-2.0-only
"""Desktop setup. GTK stays on the main thread, including during downloads."""
import sys
import threading

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango

import alloy
import guard
import installer_tui_term
import setup_plan
import voices

CSS = alloy.STYLE
style = alloy.style


def label(text, css="", width=50):
    item = alloy.keep_name(Gtk.Label(label=text, xalign=0))
    item.set_line_wrap(True)
    item.set_line_wrap_mode(Pango.WrapMode.WORD if css == "title" else Pango.WrapMode.WORD_CHAR)
    item.set_max_width_chars(width)
    return style(item, css) if css else item


def _markup_label(markup, width=58):
    item = Gtk.Label(xalign=0)
    item.set_markup(markup)
    item.set_line_wrap(True)
    item.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    item.set_max_width_chars(width)
    item.set_track_visited_links(False)
    return item


def _support_card():
    card = style(column(6), "support")
    card.add(label(setup_plan.SUPPORT_HEADING.upper(), "eyebrow", 58))
    card.add(label(setup_plan.SUPPORT_CTA, "smallhead", 58))
    for line in setup_plan.support_pango_lines():
        card.add(_markup_label(line, 58))
    return card


def column(space=10):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=space)


class Wizard:
    ui = wizard = stream_output = True

    def __init__(self, *, title="HearthAV setup", progress_title="Setting up HearthAV"):
        sheet = Gtk.CssProvider()
        sheet.load_from_data(CSS)
        screen = Gdk.Screen.get_default()
        if screen is not None:
            Gtk.StyleContext.add_provider_for_screen(screen, sheet,
                                                     Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.window = Gtk.Window(title=title)
        self.progress_title = progress_title
        self.window.set_name("setup")
        self.window.set_default_size(760, 420)
        self.window.set_position(Gtk.WindowPosition.CENTER_ALWAYS)
        self.window.connect("delete-event", self.close)
        root = column(0)
        self.window.add(root)
        try:
            self.window.set_icon_from_file(str(alloy.ICON))
        except GLib.Error:
            pass
        version = style(Gtk.Label(label=f"{guard.RELEASE}"), "edition")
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
        self.cancelled = threading.Event()
        self.answer = None
        self.pending = False
        self.progress = None
        self.cancel_btn = None
        self.log_lines = []
        self.log_view = None
        self.log_buffer = None
        self.code = 1
        self.busy("Checking your computer…")

    def page(self, title, section):
        self.progress = None
        self.cancel_btn = None
        self.log_view = None
        self.log_buffer = None
        for box in (self.banner, self.body, self.buttons):
            for child in box.get_children():
                box.remove(child)
        self.banner.add(alloy.caption(section))
        self.body.add(label(title, "title", 35))

    def show_page(self):
        self.scroll.get_vadjustment().set_value(0)
        self.window.show_all()
        self.buttons.set_visible(bool(self.buttons.get_children()))
        self.fit_page()

    def fit_page(self):
        if not self.window.get_realized():
            return
        display = self.window.get_display()
        monitor = display.get_monitor_at_window(self.window.get_window()) if display else None
        height = self.window.get_child().get_preferred_height_for_width(760).natural_height
        height = max(height, 420)
        available = monitor.get_workarea().height if monitor else 0
        if available > 50:
            height = min(height, available - 50)
        self.window.resize(760, height)

    def _copy_log(self, *_):
        display = self.window.get_display()
        if display is not None:
            clipboard = Gtk.Clipboard.get_default(display)
            clipboard.set_text("\n".join(self.log_lines), -1)

    def _make_log_pane(self, *, height=220):
        frame = style(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0), "logbox")
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroller.set_min_content_height(height)
        view = style(Gtk.TextView(editable=False, cursor_visible=False,
                                  wrap_mode=Gtk.WrapMode.WORD_CHAR), "logview")
        view.set_left_margin(10)
        view.set_right_margin(10)
        view.set_top_margin(8)
        view.set_bottom_margin(8)
        view.get_accessible().set_name("Live installer log")
        buf = view.get_buffer()
        if self.log_lines:
            buf.set_text("\n".join(self.log_lines) + "\n")
        scroller.add(view)
        frame.pack_start(scroller, True, True, 0)
        return frame, view, buf

    def _append_log_ui(self, line):
        self.log_lines.append(line)
        if len(self.log_lines) > 4000:
            del self.log_lines[:len(self.log_lines) - 4000]
        if self.log_buffer is not None and self.log_view is not None:
            end = self.log_buffer.get_end_iter()
            self.log_buffer.insert(end, line + "\n")
            mark = self.log_buffer.create_mark(None, self.log_buffer.get_end_iter(), False)
            self.log_view.scroll_mark_onscreen(mark)
            self.log_buffer.delete_mark(mark)
        return False

    def log(self, text):
        for line in str(text).splitlines():
            clean = installer_tui_term.sanitize_terminal_text(
                line, unicode_ok=True, max_len=512
            ).rstrip()
            if not clean:
                continue
            print(clean, flush=True)
            GLib.idle_add(self._append_log_ui, clean)

    def _cancel_progress(self, *_):
        if not self.cancelled.is_set():
            self.cancelled.set()
            if self.cancel_btn is not None:
                self.cancel_btn.set_sensitive(False)
                self.cancel_btn.set_label("Cancelling…")
            if getattr(self, "detail", None) is not None:
                self.detail.set_text("Cancelling setup safely…")
            self._append_log_ui("Cancellation requested by user; stopping current step…")

    def busy(self, text, percent=None):
        if not self.progress:
            self.page(self.progress_title, "PROGRESS")
            self.detail = label(text, "smallhead", 58)
            self.body.add(self.detail)
            self.progress = Gtk.ProgressBar()
            self.progress.set_show_text(True)
            self.body.add(self.progress)
            self.percent_note = label("", "sub", 58)
            self.body.add(self.percent_note)
            log_header = Gtk.Box(spacing=8)
            log_header.pack_start(label("LIVE INSTALLER OUTPUT", "eyebrow", 40), True, True, 0)
            copy_btn = Gtk.Button(label="Copy log")
            copy_btn.connect("clicked", self._copy_log)
            log_header.pack_end(copy_btn, False, False, 0)
            self.body.add(log_header)
            pane, self.log_view, self.log_buffer = self._make_log_pane(height=230)
            self.body.pack_start(pane, True, True, 0)
            self.body.add(label("Keep this window open. Live output streams below as each step runs.", "sub", 58))
            self.cancel_btn = Gtk.Button(label="Cancel")
            self.cancel_btn.connect("clicked", self._cancel_progress)
            self.cancel_btn.set_sensitive(not self.cancelled.is_set())
            self.buttons.set_sensitive(True)
            self.buttons.pack_end(self.cancel_btn, False, False, 0)
            self.show_page()
        self.detail.set_text(text)
        if percent is None:
            self.progress.set_text("Working…")
            alloy.activity(self.progress, True)
            self.percent_note.set_text("")
        else:
            clamped = max(0, min(100, int(round(percent))))
            alloy.activity(self.progress, False)
            self.progress.set_fraction(clamped / 100.0)
            self.progress.set_text(f"{clamped}%")
            self.percent_note.set_text(f"Overall progress: {clamped}%")
        if self.log_buffer is not None and self.log_view is not None:
            end = self.log_buffer.get_end_iter()
            mark = self.log_buffer.create_mark(None, end, False)
            self.log_view.scroll_mark_onscreen(mark)
            self.log_buffer.delete_mark(mark)

    def close(self, *_):
        if self.pending:
            self.reply(None)
        elif self.progress is not None:
            self._cancel_progress()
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

    def step(self, text, percent=None):
        banner = f"=== [{int(round(percent)):>3d}%] {text} ===" if percent is not None else f"=== {text} ==="
        print(banner, flush=True)
        GLib.idle_add(self._append_log_ui, banner)
        GLib.idle_add(self.busy, text, percent)

    def maintenance(self):
        def draw():
            self.page("HearthAV is already installed", "MAINTENANCE")
            self.body.add(label("Close the app first. Update it, change what runs at sign-in, or remove it. "
                                "Your history and quarantined files will stay on this computer."))
            self.button("Update or change", "update", "primary")
            self.button("Remove…", "remove", "remove")
            self.button("Cancel", None)
        return self.ask(draw)

    def confirm_activation(self, wall_label, gate_label, *, note=None):
        def draw():
            self.page("Finish enabling BPF LSM & HearthWall", "FINISH ACTIVATION")
            self.body.add(label(
                "Your computer restarted with BPF LSM active. Enable full kernel protection "
                "now — your installed HearthAV app, threat database, and preferences stay unchanged."
            ))
            if note:
                self.body.add(label(note, "hint"))
            summary = (
                f"Kernel mode · Full BPF LSM\n"
                f"HearthWall · {wall_label}\n"
                f"HearthGate · {gate_label}"
            )
            self.body.add(label(summary, "smallhead"))
            self.body.add(label("Linux will ask for your administrator password once.", "hint"))
            self.button("Enable protection", True, "primary")
            self.button("Remind me later", False)
        result = self.ask(draw)
        if result:
            self.progress_title = "Activating BPF LSM & HearthWall"
            self.step("Enabling BPF LSM & HearthWall…", 10)
        return bool(result)

    def configure(self, name, steam, available, options, can_pin, installed, had_core, *,
                  advice=None, wall_support=None, offline_info=None):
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
                immune = toggle("HearthImmune behavioral containment & recovery", profile.immune_heal)
                immune.set_sensitive(profile.can_immune)
                self.body.add(label(
                    "Runs the live behavioral sentinel in the monitor with reversible throttling/stasis (M1/M2), "
                    "pre-write shadow recovery and persistence healing on confirmed intrusion alerts, plus "
                    "'hearthav immune' thaw, verify and undo."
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
            rescue_check = None
            if offline_info and not steam:
                if offline_info.get("rescue_deb") or offline_info.get("rescue_embedded"):
                    rlbl = ("Update Debian Live Offline Recovery (HearthAV Rescue)"
                            if offline_info.get("rescue_installed")
                            else "Install Debian Live Offline Recovery (HearthAV Rescue)")
                    rescue_check = Gtk.CheckButton(label=rlbl)
                    rescue_check.set_active(bool(options.rescue or options.offline))
                    self.body.add(rescue_check)
                    self.body.add(label(
                        "Installs the graphical offline scanner and saves a verified bootable ISO "
                        "in ~/HearthAV-Rescue/. Setup leaves USB drives untouched.", "sub"))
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
            self.body.add(label(note, "hint"))

            def choose():
                options.unified = bool(full and full.get_active())
                options.wall = wall.get_active_id() if options.unified else "off"
                options.gate = gate.get_active_id() if options.unified else "off"
                options.watch = watch.get_active() and not steam
                options.desktop = pin.get_active()
                if rescue_check is not None:
                    enabled_rescue = rescue_check.get_active()
                    options.rescue = enabled_rescue
                    options.offline = enabled_rescue
                else:
                    options.rescue = False
                    options.offline = False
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
            self.step("Checking what needs to be installed…", 5)
        return result

    def message(self, text, action=None, error=False, attention=False, fresh_install=False, support=False):
        remove = action == "Remove HearthAV"
        show_support = bool((support or action == "Open HearthAV") and not error and not remove)
        print(text, flush=True)
        if show_support:
            print("\n" + setup_plan.support_text(clickable=setup_plan.terminal_links_ok(sys.stdout)), flush=True)

        def draw():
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
            self.body.add(label(text.removeprefix("Setup stopped. "), width=58))
            if show_support:
                self.body.add(_support_card())
            lines = getattr(self, "log_lines", None)
            if isinstance(lines, list) and lines and not remove:
                exp = Gtk.Expander(label=f"Installation log ({len(lines)} lines)")
                exp.set_expanded(bool(error or attention))
                exp.connect("notify::expanded", lambda *_: GLib.idle_add(self.fit_page))
                log_box = column(6)
                pane, _, _ = self._make_log_pane(height=180)
                log_box.pack_start(pane, True, True, 0)
                copy_row = Gtk.Box(spacing=8)
                copy_btn = Gtk.Button(label="Copy log")
                copy_btn.connect("clicked", self._copy_log)
                copy_row.pack_end(copy_btn, False, False, 0)
                log_box.add(copy_row)
                exp.add(log_box)
                self.body.add(exp)
            if action:
                self.button(action, True, "danger" if remove else "primary")
            self.button("Cancel" if remove else "Close", None)
        return self.ask(draw)


def launch(execute, args):
    if getattr(args, "finish_activation", False):
        wizard = Wizard(title="HearthAV — Finish Activation",
                        progress_title="Activating BPF LSM & HearthWall")
    else:
        wizard = Wizard()

    def work():
        try:
            wizard.code = execute(wizard, args)
        except Exception as exc:
            wizard.code = 1
            wizard.log(f"Unexpected setup failure ({type(exc).__name__}): {exc}")
            wizard.message(
                f"Setup stopped unexpectedly ({type(exc).__name__}): {exc}\n"
                "Expand the installation log below for details.",
                error=True,
            )
        finally:
            GLib.idle_add(Gtk.main_quit)

    threading.Thread(target=work, daemon=True).start()
    Gtk.main()
    # Dismiss the wizard immediately, even if the installation chime is still playing.
    wizard.window.destroy()
    return wizard.code
