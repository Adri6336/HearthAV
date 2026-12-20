#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real GTK setup page under Xvfb, without running setup."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from setup_desktop import Options
from setup_ui import Gdk, GLib, Gtk, Wizard


def children(widget):
    if isinstance(widget, Gtk.Container):
        for child in widget.get_children():
            yield child
            yield from children(child)


def settle():
    loop = GLib.MainLoop()
    GLib.timeout_add(260, loop.quit)
    loop.run()


def check(options, available, choice, *, installed=False, picture=None):
    wizard = Wizard()
    wizard.step = lambda text: None

    def use_page(draw):
        draw()
        wizard.pending = True
        wizard.buttons.set_sensitive(True)
        wizard.show_page()
        settle()
        items = list(children(wizard.body))
        menus = {w.get_accessible().get_name(): w for w in items if isinstance(w, Gtk.ComboBoxText)}
        if available:
            assert set(menus) == {"HearthWall", "HearthGate"}
            section, = [w for w in items if isinstance(w, Gtk.Expander)]
            assert section.get_sensitive() == options.unified
            assert section.get_expanded() == (options.wall != "off" or options.gate != "off")
            assert menus["HearthWall"].get_active_id() == options.wall
            assert menus["HearthGate"].get_active_id() == options.gate
            full, simple = [w for w in items if isinstance(w, Gtk.RadioButton)]
            simple.set_active(True)
            assert not section.get_sensitive()
            full.set_active(True)
            assert section.get_sensitive()
            section.set_expanded(True)
            assert menus["HearthWall"].set_active_id("autonomous")
            assert menus["HearthGate"].set_active_id("enforce")
            settle()
            for menu in menus.values():
                assert menu.get_mapped() and menu.get_allocated_width() > 0
            if choice == "scanner":
                simple.set_active(True)
        else:
            assert not menus
        label = "Cancel" if choice == "cancel" else ("Update HearthAV" if installed else "Install HearthAV")
        button, = [item for item in wizard.buttons.get_children() if item.get_label() == label]
        assert button.get_mapped() and button.get_sensitive()
        if picture:
            window = wizard.window.get_window()
            image = Gdk.pixbuf_get_from_window(window, 0, 0, window.get_width(), window.get_height())
            assert image.savev(str(picture), "png", [], [])
        button.clicked()
        return wizard.answer

    wizard.ask = use_page
    before = vars(options).copy()
    answer = wizard.configure("Test desktop", False, available, options, True, installed, installed)
    if choice == "cancel":
        assert answer is None and vars(options) == before
    elif choice == "unified":
        assert answer is True and options.unified and (options.wall, options.gate) == ("autonomous", "enforce")
    else:
        assert answer is True and not options.unified and (options.wall, options.gate) == ("off", "off")
    wizard.window.destroy()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--picture", type=Path, help="optional PNG of the local test page")
    args = parser.parse_args()
    check(Options(True, True), True, "unified", picture=args.picture)
    check(Options(True, True, True, "shadow", "shadow"), True, "scanner", installed=True)
    check(Options(False, False), True, "unified")
    check(Options(True, True, False, "shadow", "enforce"), True, "cancel", installed=True)
    check(Options(False, False), False, "scanner")
    print("GTK defense choices, defaults, updates, scanner-only and cancellation passed")
