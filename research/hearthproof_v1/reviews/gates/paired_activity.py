"""Exercise only the GTK 3 Activity page in a private Xvfb session."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys

sys.path[:0] = sorted(str(p.resolve()) for p in Path("HearthAV/src").iterdir() if p.is_dir())
import desktop_appearance
import desktop_review
import desktop_widgets as w
from desktop_review import Gtk, Gdk, GLib
import alloy

PLAN = json.loads(Path(__file__).with_name("paired_controls.json").read_bytes())


def require(ok, why):
    if not ok:
        raise ValueError(why)


class View(desktop_review.ReviewAndActivityMixin, Gtk.Window):
    """Preserve the application viewport, reserve navigation and omit background work."""

    def __init__(self, width, height, skin):
        super().__init__(title="Activity fixture")
        self.set_default_size(width, height)
        self.set_name("hearth")
        self.exporting = False
        self.records = self.visible_records = None
        chrome = w.style(w.box(True, 0, "console"), "skin-" + skin)
        chrome.connect("size-allocate", desktop_appearance.Appearance.check_size)
        self.add(chrome)
        w.put(chrome, alloy.header("Security center", w.label("LINUX", role="edition")), alloy.rail())
        self.viewport = Gtk.ScrolledWindow()
        chrome.pack_start(self.viewport, True, True, 0)
        root = w.box(gap=12, role="workspace")
        self.viewport.add(root)
        nav = w.box(True, gap=12)
        nav.set_size_request(186, -1)
        w.put(root, w.scroll(nav))
        self.stack = Gtk.Stack()
        self.stack.set_homogeneous(False)
        root.pack_start(self.stack, True, True, 0)
        self.activity_page()
        footer = w.box(role="footer")
        w.put(footer, w.label("Local activity", role="muted"))
        w.put(chrome, footer)
        self.show_all()
        self.get_window().focus(Gdk.CURRENT_TIME)
        self.stack.set_visible_child_name("Activity")

    def set_state(self, state):
        metadata = dict(marked_safe=state == "marked", scope="sha256", quarantined=state == "isolated",
                        actor="reviewer", marked_at=45678, suppressed_observations=2, rule_id="other.local")
        record = (12345, "review", "/home/river/Projects/garden/swatches-木.txt",
                  "Review the sample card before selecting a color.", "8" * 64, 7, metadata)
        self.records = [] if state == "empty" else [record]
        self._apply_activity_filter()
        self.viewport.get_hadjustment().set_value(0)
        self.viewport.get_vadjustment().set_value(0)
        self.activity_search.grab_focus()

    def buttons(self):
        def children(widget):
            if isinstance(widget, Gtk.Button) and widget.get_label() == "Restore…":
                yield widget
            if isinstance(widget, Gtk.Container):
                for child in widget.get_children():
                    yield from children(child)

        restore, = children(self)
        return [self.inspect, self.deep_probe_btn, self.activity_export,
                self.isolate, self.allow, self.dismiss_btn, restore]


def settle():
    loop = GLib.MainLoop()
    GLib.timeout_add(40, loop.quit)
    loop.run()
    while Gtk.events_pending():
        Gtk.main_iteration_do(False)


def measure(view, state):
    buttons = view.buttons()
    labels = PLAN["action_order"].copy()
    if state == "isolated":
        labels[3] = "✓ Quarantined"
    if state == "marked":
        labels[4] = "Undo safe…"
    require([b.get_label() for b in buttons] == labels, "action labels")
    require(all(b.get_mapped() and b.get_can_focus() for b in buttons), "visibility/focus")
    require("".join(str(int(b.get_sensitive())) for b in buttons) == PLAN["enabled"][state], "sensitivity")
    require(bool(view.selected()) == (state != "empty"), "selection")
    require(view.activity_search.get_accessible().get_name() == "Filter activity by path, rule, or reason",
            "search accessibility")
    viewport = view.viewport
    rectangles = []
    for button in buttons:
        x, y = button.translate_coordinates(viewport, 0, 0)
        width, height = button.get_allocated_width(), button.get_allocated_height()
        require(width >= button.get_preferred_width()[0] and height > 0, "button truncated")
        for left, top, right, bottom in rectangles:
            require(x >= right or x + width <= left or y >= bottom or y + height <= top, "overlap")
        rectangles.append((x, y, x + width, y + height))
    adjust = viewport.get_hadjustment()
    overflow = round(adjust.get_upper() - adjust.get_page_size())
    outside = sum(left < 0 or right > adjust.get_page_size() for left, _, right, _ in rectangles)
    rows = len({top for _, top, _, _ in rectangles})
    enabled = [button for button in buttons if button.get_sensitive()]
    enabled[0].grab_focus()
    require(enabled[0].has_focus() and view.get_focus() == enabled[0], "first enabled button not focused")
    visited = [enabled[0]]
    for _ in range(2 * len(buttons)):
        if len(visited) == len(enabled):
            break
        view.emit("move-focus", Gtk.DirectionType.TAB_FORWARD)
        target = view.get_focus()
        if target in buttons:
            visited.append(target)
    search = view.activity_search
    text_width = search.create_pango_layout(search.get_placeholder_text()).get_pixel_size()[0]
    excess = max(0, text_width - search.get_text_area().width)
    return [overflow, outside, rows, int(visited == enabled), excess]


def main():
    settings = Gtk.Settings.get_default()
    settings.set_property("gtk-enable-animations", False)
    settings.set_property("gtk-font-name", "DejaVu Sans 10")
    screen = Gdk.Screen.get_default()
    provider = Gtk.CssProvider()
    provider.load_from_data(desktop_appearance.style_data())
    Gtk.StyleContext.add_provider_for_screen(screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    scale = int(os.environ["GDK_SCALE"])
    percent = round(100 * float(os.environ["GDK_DPI_SCALE"]))
    dpi = round(screen.get_resolution(), 2)
    require(abs(dpi - 96 * percent / 100) < 1, f"unexpected logical DPI {dpi}")
    results = {}
    for skin in PLAN["skins"]:
        for width, height in PLAN["width_height"]:
            view = View(width, height, skin)
            settle()
            require(view.get_scale_factor() == scale, "pixel scale mismatch")
            require(tuple(view.get_size()) == (width, height), "requested window size not used")
            for state in PLAN["enabled"]:
                view.set_state(state)
                settle()
                results[f"{skin}/{width}/{state}"] = measure(view, state)
            view.destroy()
    print(json.dumps(dict(gtk=[Gtk.get_major_version(), Gtk.get_minor_version(), Gtk.get_micro_version()],
                          dpi=dpi, scale=scale, observations=results), sort_keys=True))


if __name__ == "__main__":
    main()
