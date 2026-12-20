# SPDX-License-Identifier: GPL-2.0-only
"""Alloy Hearth command review, in a screen-edge window or a Wayland overlay."""
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk, GLib, Pango

import alloy

VERDICTS = {
    "T0": ("Low risk", "No suspicious behavior detected.", "good", "emblem-ok-symbolic"),
    "T1": ("Review changes", "Check that you intended these actions.", "info", "dialog-information-symbolic"),
    "T2": ("Use caution", "Check the targets and permissions first.", "warn", "dialog-warning-symbolic"),
    "T3": ("Dangerous", "Discard this unless you can verify every step.", "danger", "dialog-warning-symbolic"),
    "T4": ("Critical risk", "Don’t run this command. Discard it.", "danger", "dialog-error-symbolic"),
    "unknown": ("Check incomplete", "HearthAV couldn’t verify the whole command.", "warn", "dialog-question-symbolic"),
}
STYLE = b"""
#hearth .drawer {border:1px solid #393541; background:#f3dfcf;}
#hearth .drawer .chrome {padding:6px 12px 6px 8px;}
#hearth .drawer .brand {font-size:12pt;}
#hearth .drawer .status {border-left:4px solid #655871; padding:14px; background:#fffaf4;}
#hearth .drawer .status image, #hearth .drawer spinner {color:#514657;}
#hearth .drawer .good {background:#edf6eb; border-color:#306748;}
#hearth .drawer .good image, #hearth .drawer .good .heading {color:#245839;}
#hearth .drawer .warn {background:#fff2d9; border-color:#af6317;}
#hearth .drawer .warn image, #hearth .drawer .warn .heading {color:#86420d;}
#hearth .drawer .danger {background:#fff0e6; border-color:#ae3424;}
#hearth .drawer .danger image, #hearth .drawer .danger .heading {color:#9a291a;}
#hearth .drawer .steps {background:#fffaf4;}
#hearth .drawer .step {border-bottom:1px solid #ded2cb; padding:12px;}
#hearth .drawer .index {color:#97412d; font:bold 11pt Monospace;}
#hearth .drawer .note {font-size:10pt; color:#554a55;}
#hearth .drawer .note.badge {font-weight:bold;color:#9a291a;}
#hearth .drawer .caption {padding:7px 12px;}
"""


def label(text="", role=None):
    w = Gtk.Label(label=text, xalign=0)
    w.set_line_wrap(True)
    w.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    w.set_max_width_chars(36)
    return alloy.style(w, role) if role else w


def column(gap=0):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=gap)


def anchor(window):
    """Use a non-interactive keyboard layer where the desktop supports it."""
    try:
        gi.require_version("GtkLayerShell", "0.1")
        from gi.repository import GtkLayerShell as layer
    except (ImportError, ValueError):
        return
    if not layer.is_supported():
        return
    layer.init_for_window(window)
    layer.set_layer(window, layer.Layer.OVERLAY)
    layer.set_keyboard_mode(window, layer.KeyboardMode.NONE)
    for edge, margin in ((layer.Edge.TOP, 42), (layer.Edge.RIGHT, 16)):
        layer.set_anchor(window, edge, True)
        layer.set_margin(window, edge, margin)


class Drawer:
    """Do not focus or grab keys from the application where the user copied."""
    def __init__(self, overlay=None, wayland=False):
        self.overlay = overlay
        self.wayland = wayland
        self.frame = alloy.style(column(), "drawer")
        self.frame.set_size_request(418, -1)
        self.frame.set_direction(Gtk.TextDirection.LTR)
        self.animation = None
        self.on_close = None
        self.busy = False
        self.css = Gtk.CssProvider()
        self.css.load_from_data(STYLE if overlay else alloy.STYLE + STYLE)
        Gtk.StyleContext.add_provider_for_screen(self.frame.get_screen(), self.css,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        if overlay or wayland:
            self.revealer = Gtk.Revealer(transition_type=Gtk.RevealerTransitionType.SLIDE_LEFT,
                                         transition_duration=225, halign=Gtk.Align.END,
                                         valign=Gtk.Align.START, margin_top=24 if overlay else 0)
            self.revealer.add(self.frame)
            self.revealer.show()
        if overlay:
            overlay.add_overlay(self.revealer)
        else:
            self.window = Gtk.Window(title="HearthAV · Bash inspector", decorated=False,
                                     resizable=False, skip_taskbar_hint=True, skip_pager_hint=True,
                                     focus_on_map=False)
            self.window.set_name("hearth")
            self.window.set_keep_above(True)
            self.window.set_type_hint(Gdk.WindowTypeHint.UTILITY)
            self.window.set_icon_from_file(str(alloy.ICON))
            if wayland:
                anchor(self.window)
                self.window.add(self.revealer)
                self.revealer.connect("notify::child-revealed", self.revealed)
            else:
                self.window.add(self.frame)
            self.window.connect("delete-event", self.close_window)
            self.window.connect("key-press-event", self.key)
        header = alloy.style(Gtk.Box(spacing=8), "chrome")
        header.add(alloy.shield(42))
        header.add(alloy.style(Gtk.Label(label="HEARTHAV"), "brand"))
        header.pack_end(alloy.style(Gtk.Label(label="BASH INSPECTOR"), "edition"), False, False, 0)
        self.frame.add(header)
        self.frame.add(alloy.rail())
        body = column(12)
        body.set_border_width(14)
        self.frame.add(body)
        self.status = alloy.style(Gtk.Box(spacing=12), "status")
        self.spinner = Gtk.Spinner(width_request=30, height_request=30)
        self.icon = Gtk.Image(pixel_size=30)
        self.status.add(self.spinner)
        self.status.add(self.icon)
        words = column(4)
        self.heading = label(role="heading")
        self.detail = label(role="note")
        words.add(self.heading)
        words.add(self.detail)
        self.status.pack_start(words, True, True, 0)
        body.add(self.status)
        buttons = Gtk.Box(spacing=9, homogeneous=True)
        self.copy = Gtk.Button(label="Close and Copy")
        self.copy.connect("clicked", lambda *_: self.on_close(True))
        self.discard = alloy.style(Gtk.Button(label="Close and Discard"), "primary")
        self.discard.connect("clicked", lambda *_: self.on_close(False))
        buttons.add(self.copy)
        buttons.add(self.discard)
        body.add(buttons)
        self.note = label(role="note")
        body.add(self.note)
        self.report = alloy.style(column(), "panel")
        self.report.add(label("WHAT IT WOULD DO", "caption"))
        self.view = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,
                                       vscrollbar_policy=Gtk.PolicyType.AUTOMATIC,
                                       propagate_natural_height=True)
        self.steps = alloy.style(column(), "steps")
        self.view.add(self.steps)
        self.report.add(self.view)
        body.add(self.report)
        self.frame.show_all()

    def close_window(self, *_):
        self.on_close(self.busy)
        return True

    def revealed(self, widget, *_):
        if not widget.get_reveal_child() and not widget.get_child_revealed():
            self.window.hide()

    def key(self, _, event):
        return event.keyval == Gdk.KEY_Escape and self.close_window()

    def loading(self):
        self.busy = True
        self.set_status("Inspecting command…", "Checking locally without running it.", "info")
        self.note.set_text("Clearing the clipboard…")
        self.note.get_style_context().remove_class("badge")
        self.copy.set_tooltip_text("Stop reviewing and restore the original command.")
        self.report.hide()
        self.discard.hide()
        self.spinner.show()
        self.spinner.start()
        self.icon.hide()
        if self.overlay:
            self.view.set_max_content_height(max(110, self.overlay.get_allocated_height() - 355))
            self.revealer.set_reveal_child(True)
            return
        display = self.window.get_display()
        if self.wayland:
            area = display.get_monitor(0).get_workarea()
            self.view.set_max_content_height(min(385, max(110, area.height - 385)))
            self.window.show()
            self.revealer.set_reveal_child(True)
            return
        _, x, y = display.get_default_seat().get_pointer().get_position()
        area = display.get_monitor_at_point(x, y).get_workarea()
        self.view.set_max_content_height(min(385, max(110, area.height - 385)))
        self.right = area.x + area.width
        self.top = area.y + min(42, area.height // 20)
        self.window.move(self.right - 1, self.top)
        self.window.show()
        self.slide(True)

    def cleared(self, ok):
        if ok:
            self.note.set_text("Clipboard cleared. Nothing was run.")
        else:
            self.warning("Couldn’t confirm the clipboard was cleared. Don’t paste yet.")

    def warning(self, text):
        alloy.style(self.note, "badge").set_text(text)

    def copy_failed(self):
        self.spinner.stop()
        self.spinner.hide()
        self.busy = False
        self.discard.show()
        self.set_status("Copy failed", "Try again or discard this command.", "warn")
        self.warning("HearthAV couldn’t confirm the clipboard contents.")

    def set_status(self, title, description, role):
        context = self.status.get_style_context()
        for name in ("good", "info", "warn", "danger"):
            context.remove_class(name)
        context.add_class(role)
        self.heading.set_text(title)
        self.detail.set_text(description)

    def result(self, tier, steps):
        self.busy = False
        self.spinner.stop()
        self.spinner.hide()
        self.discard.show()
        self.copy.set_tooltip_text("Restore the exact text, including any hidden characters.")
        title, description, role, symbol = VERDICTS[tier]
        self.set_status(title, description, role)
        self.icon.set_from_icon_name(symbol, Gtk.IconSize.DIALOG)
        self.icon.show()
        for i, step in enumerate(steps, 1):
            row = alloy.style(Gtk.Box(spacing=12), "step")
            number = label(f"{i:02d}", "index")
            number.set_valign(Gtk.Align.START)
            row.add(number)
            row.pack_start(label(step), True, True, 0)
            self.steps.add(row)
        self.report.show_all()
        self.view.get_vadjustment().set_value(0)

    def slide(self, opening):
        if self.animation is not None:
            self.window.remove_tick_callback(self.animation)
        width = self.frame.get_preferred_width().natural_width
        start = GLib.get_monotonic_time()
        duration = 235000 if opening else 150000

        def move(widget, clock):
            t = min(1, max(0, (clock.get_frame_time() - start) / duration))
            if not widget.get_settings().get_property("gtk-enable-animations"):
                t = 1
            fraction = 1 - (1 - t)**3 if opening else 1 - t**3
            widget.move(self.right - round((width + 16) * fraction), self.top)
            if t >= 1:
                self.animation = None
                if not opening:
                    widget.hide()
                return False
            return True

        self.animation = self.window.add_tick_callback(move)

    def hide(self):
        self.spinner.stop()
        if self.overlay or self.wayland:
            self.revealer.set_reveal_child(False)
            if self.wayland and not self.revealer.get_child_revealed():
                self.window.hide()
        elif self.window.get_visible():
            self.slide(False)
        for child in self.steps.get_children():
            child.destroy()

    def destroy(self):
        Gtk.StyleContext.remove_provider_for_screen(self.frame.get_screen(), self.css)
        if self.overlay:
            self.revealer.destroy()
        else:
            self.window.destroy()
