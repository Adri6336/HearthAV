# SPDX-License-Identifier: GPL-2.0-only
"""Command review in a screen-edge window or a Wayland overlay."""
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk, GLib, Pango

import alloy

OPEN_MS, CLOSE_MS = 225, 150

VERDICTS = {
    "T0": ("Low risk", "No suspicious actions found in the steps checked.", "good", "emblem-ok-symbolic"),
    "T1": ("Review changes", "Check that you intended these actions.", "info", "dialog-information-symbolic"),
    "T2": ("Use caution", "Check the targets and permissions first.", "warn", "dialog-warning-symbolic"),
    "T3": ("Dangerous", "Discard this unless you can verify every step.", "danger", "dialog-warning-symbolic"),
    "T4": ("Critical risk", "Don’t run this command. Discard it.", "danger", "dialog-error-symbolic"),
    "unknown": ("Check incomplete", "HearthAV couldn’t verify the whole command.", "warn", "dialog-question-symbolic"),
}
STYLE = b"""
#hearth .drawer {border:1px solid #100d16;}
#hearth .drawer .chrome {padding:7px 12px;}
#hearth .drawer .brand {font-size:14.5pt;}
#hearth .drawer .status {border-left:4px solid #655871; border-radius:8px 0 0 0; padding:12px;}
#hearth .drawer .status .heading {font-size:16pt;}
#hearth .drawer .status image, #hearth .drawer spinner {color:#524856;}
#hearth .drawer .good {background:#edf6eb; border-color:#306748;}
#hearth .drawer .good image, #hearth .drawer .good .heading {color:#245839;}
#hearth .drawer .warn {background:#fff2d9; border-color:#af6317;}
#hearth .drawer .warn image, #hearth .drawer .warn .heading {color:#86420d;}
#hearth .drawer .danger {background:#ffe6d3; border-color:#9e281a;}
#hearth .drawer .danger image, #hearth .drawer .danger .heading {color:#92251c;}
#hearth .drawer .actions {padding:10px; border-top:1px solid #dfd9d6;}
#hearth .drawer .note {background:#f0ebe7; padding:8px 12px; border-top:1px solid #cfc3c3;
                      font-size:10pt; color:#544a54;}
#hearth .drawer .note.badge {font-weight:bold; color:#9e281a;}
#hearth .drawer .step {border-bottom:1px solid #e9e1dd; padding:10px 13px; background:#fffaf4;}
#hearth .drawer .step:last-child, #hearth .drawer .note {border-radius:0 0 8px 0; border-bottom:0;}
#hearth .drawer .index {color:#756670; font:9pt "Liberation Mono", Monospace;}
"""


def label(text="", role=None):
    w = Gtk.Label(label=text, xalign=0)
    w.set_line_wrap(True)
    w.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    w.set_max_width_chars(36)
    return alloy.style(w, role) if role else w


def step_label(text):
    """Keep paths literal and avoid repeated word-wrap retries on long tokens."""
    widget = label(text)
    attrs = Pango.AttrList()
    attrs.insert(Pango.attr_insert_hyphens_new(False))
    widget.set_attributes(attrs)
    if any(len(token) > 48 for token in text.split()):
        widget.set_line_wrap_mode(Pango.WrapMode.CHAR)
    return widget


def column(gap=0):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=gap)


def anchor(window):
    """Use a non-interactive keyboard layer where the desktop supports it."""
    try:
        gi.require_version("GtkLayerShell", "0.1")
        from gi.repository import GtkLayerShell as layer
        # Older typelibs can load without the keyboard API. Check the full
        # interface before converting the window to a layer surface.
        if not layer.is_supported() or not all(callable(getattr(layer, name, None)) for name in
                ("init_for_window", "set_layer", "set_keyboard_mode", "set_anchor", "set_margin")):
            return
        overlay, keyboard = layer.Layer.OVERLAY, layer.KeyboardMode.NONE
        edges = ((layer.Edge.TOP, 42), (layer.Edge.RIGHT, 16))
    except (ImportError, ValueError, AttributeError):
        return
    layer.init_for_window(window)
    layer.set_layer(window, overlay)
    layer.set_keyboard_mode(window, keyboard)
    for edge, margin in edges:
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
        self.position = 0
        self.on_close = None
        self.busy = False
        self.css = Gtk.CssProvider()
        self.css.load_from_data(STYLE if overlay else alloy.STYLE + STYLE)
        Gtk.StyleContext.add_provider_for_screen(self.frame.get_screen(), self.css,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        if overlay or wayland:
            self.revealer = Gtk.Revealer(transition_type=Gtk.RevealerTransitionType.SLIDE_LEFT,
                                         halign=Gtk.Align.END,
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
        self.frame.add(alloy.header("Bash inspector"))
        self.frame.add(alloy.rail())
        body = column(12)
        body.set_border_width(12)
        self.frame.add(body)
        review = alloy.style(column(), "panel")
        body.add(review)
        self.status = alloy.style(Gtk.Box(spacing=12), "status")
        indicator = Gtk.Overlay()
        self.spinner = Gtk.Spinner(width_request=30, height_request=30, valign=Gtk.Align.CENTER)
        self.icon = Gtk.Image(pixel_size=30)
        self.spinner.connect("notify::active", lambda item, *_: self.icon.set_visible(not item.props.active))
        indicator.add(self.spinner)
        indicator.add_overlay(self.icon)
        self.status.add(indicator)
        words = column(4)
        self.heading = label(role="heading")
        self.detail = label(role="muted")
        words.add(self.heading)
        words.add(self.detail)
        self.status.pack_start(words, True, True, 0)
        review.add(self.status)
        buttons = alloy.style(Gtk.Box(spacing=9, homogeneous=True), "actions")
        self.copy = Gtk.Button(label="Close and Copy")
        self.copy.connect("clicked", lambda *_: self.on_close(True))
        self.discard = alloy.style(Gtk.Button(label="Close and Discard"), "primary")
        self.discard.connect("clicked", lambda *_: self.on_close(False))
        buttons.add(self.copy)
        buttons.add(self.discard)
        review.add(buttons)
        self.note = label(role="note")
        review.add(self.note)
        self.report = alloy.style(column(), "panel")
        self.report.add(alloy.caption("WHAT IT WOULD DO"))
        self.view = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,
                                       vscrollbar_policy=Gtk.PolicyType.AUTOMATIC,
                                       propagate_natural_height=True)
        self.steps = column()
        self.view.add(self.steps)
        self.report.add(self.view)
        body.add(self.report)
        self.frame.show_all()
        self.note.connect("style-updated", self.fit_report)

    def close_window(self, *_):
        self.on_close(self.busy)
        return True

    def revealed(self, widget, *_):
        if not widget.get_reveal_child() and not widget.get_child_revealed():
            self.window.hide()

    def reveal(self, opening):
        duration = OPEN_MS if opening else CLOSE_MS
        self.revealer.set_transition_duration(duration if alloy.motion_enabled(self.frame) else 0)
        self.revealer.set_reveal_child(opening)

    def key(self, _, event):
        return event.keyval == Gdk.KEY_Escape and self.close_window()

    def loading(self):
        self.busy = True
        close = "Escape" if self.overlay else "Escape or closing the window"
        self.set_status("Inspecting command…", f"Checking without running it. {close} requests the original back.",
                        "info", "dialog-information-symbolic")
        self.note.set_text("Clearing the clipboard…")
        self.note.get_style_context().remove_class("badge")
        self.copy.show()
        self.copy.set_tooltip_text("Stop reviewing and restore the original command.")
        self.discard.set_label("Close and Discard")
        self.discard.set_tooltip_text("Dismiss without restoring. A failed clear may leave the command in place.")
        self.present_review()

    def unavailable(self):
        self.busy = False
        self.set_status("No review available", "Copy up to 256 KiB of plain text and try again. "
                        "Private clipboard formats are skipped.", "warn", "dialog-information-symbolic")
        self.note.set_text("HearthAV didn’t change the clipboard. Escape closes this message.")
        self.note.get_style_context().remove_class("badge")
        self.copy.hide()
        self.discard.set_label("Close")
        self.discard.set_tooltip_text("Dismiss this message.")
        self.present_review()

    def present_review(self):
        self.report.hide()
        self.view.set_size_request(-1, -1)
        self.discard.show()
        if self.overlay:
            self.reveal(True)
            return
        display = self.window.get_display()
        if self.wayland:
            area = display.get_monitor(0).get_workarea()
            self.available_height = area.height - 42
            self.window.show()
            self.reveal(True)
            return
        _, x, y = display.get_default_seat().get_pointer().get_position()
        area = display.get_monitor_at_point(x, y).get_workarea()
        self.right = area.x + area.width
        self.top = area.y + min(42, area.height // 20)
        self.available_height = area.y + area.height - self.top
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
        self.busy = False
        self.discard.show()
        self.copy.set_tooltip_text("Try to restore the original command again.")
        self.set_status("Copy unconfirmed", "Try again or press Escape to dismiss this review.", "warn",
                        "dialog-warning-symbolic")
        self.warning("HearthAV couldn’t confirm the clipboard contents. Check before pasting.")
        self.fit_report()

    def set_status(self, title, description, role, symbol):
        context = self.status.get_style_context()
        for name in ("good", "info", "warn", "danger"):
            context.remove_class(name)
        context.add_class(role)
        self.heading.set_text(title)
        self.detail.set_text(description)
        self.icon.set_from_icon_name(symbol, Gtk.IconSize.DIALOG)
        alloy.activity(self.spinner, self.busy)

    def result(self, tier, steps):
        self.busy = False
        self.discard.show()
        self.copy.set_tooltip_text("Restore the exact text, including any hidden characters.")
        close = "Escape" if self.overlay else "Escape or closing the window"
        self.note.set_text(f"{self.note.get_text()} {close} dismisses without copying.")
        self.set_status(*VERDICTS[tier])
        for i, step in enumerate(steps, 1):
            row = alloy.style(Gtk.Box(spacing=12), "step")
            number = label(f"{i:02d}", "index")
            number.set_valign(Gtk.Align.START)
            row.add(number)
            row.pack_start(step_label(step), True, True, 0)
            self.steps.add(row)
        self.report.show_all()
        self.fit_report()
        self.view.get_vadjustment().set_value(0)

    def fit_report(self, *_):
        # Text scaling and two-line warnings change the space left for scrolling.
        if not self.report.get_visible() or not self.steps.get_children():
            return
        width = self.frame.get_preferred_width().natural_width
        minimum = self.view.get_preferred_height().minimum_height
        chrome = self.frame.get_preferred_height_for_width(width).minimum_height - minimum
        if self.overlay:
            available = self.overlay.get_allocated_height() - self.revealer.get_margin_top()
            height = available - chrome - 12
        else:
            height = min(385, self.available_height - chrome - 12)
        self.view.set_max_content_height(max(minimum, height))

    def slide(self, opening):
        """Start from the last visible frame when a fresh copy reverses a slide."""
        if self.animation is not None:
            self.window.remove_tick_callback(self.animation)
            self.animation = None
        width = self.frame.get_preferred_width().natural_width
        initial, target = self.position, int(opening)
        start = GLib.get_monotonic_time()
        duration = 1000 * (OPEN_MS if opening else CLOSE_MS)

        def move(widget, clock):
            t = 1
            if initial != target and alloy.motion_enabled(widget):
                elapsed = clock.get_frame_time() - start if clock else 0
                t = min(1, max(0, elapsed / duration))
            progress = 1 - (1 - t)**3 if opening else t**3
            self.position = initial + (target - initial) * progress
            if t >= 1 and not opening:
                widget.hide()
            else:
                widget.move(self.right - max(1, round((width + 16) * self.position)), self.top)
            if t >= 1:
                self.animation = None
            return t < 1

        if move(self.window, None):
            self.animation = self.window.add_tick_callback(move)

    def hide(self):
        alloy.activity(self.spinner, False)
        # Clear the command immediately without collapsing the panel mid-slide.
        if self.view.get_mapped():
            self.view.set_size_request(-1, self.view.get_allocated_height())
        if self.overlay or self.wayland:
            self.reveal(False)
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
