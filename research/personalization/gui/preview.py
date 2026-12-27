#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Try the production Appearance panel in a temporary profile. No scanner or monitor is started."""
import argparse
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3] / "HearthAV"


def preview(home):
    # Paths are bound on first import. Keep authorization for the current display
    # and the session audio socket, but give the panel its own disposable files.
    auth = Path.home() / ".Xauthority"
    if "XAUTHORITY" not in os.environ and auth.is_file():
        os.environ["XAUTHORITY"] = str(auth)
    os.environ.update(HOME=home, XDG_CONFIG_HOME=home + "/.config", XDG_STATE_HOME=home + "/state",
                      XDG_DATA_HOME=home + "/data", XDG_CACHE_HOME=home + "/cache")
    sys.path[:0] = [str(p) for p in sorted((ROOT / "src").iterdir()) if p.is_dir()]
    sys.path.insert(0, str(ROOT / "packaging"))
    import alloy
    import voices
    from desktop_appearance import Appearance, Gtk, GLib
    from desktop_themes import THEMES
    from desktop_widgets import box, card, label, put

    parser = argparse.ArgumentParser(description=__doc__)
    # Accept the old spelling in saved launch commands too.
    names = {"neon" if key == "y2k" else key: key for key in THEMES}
    parser.add_argument("--theme", type=lambda key: "neon" if key == "y2k" else key,
                        choices=names, default="aero")
    parser.add_argument("--check", action="store_true", help="Open briefly without playing a cue")
    args = parser.parse_args()
    key = names[args.theme]
    window = Gtk.Window(title="HearthAV · Appearance preview")
    window.set_name("hearth")
    window.set_default_size(816, 660)
    window.connect("destroy", Gtk.main_quit)
    chrome = box(True, 0, "console")
    window.add(chrome)
    app = Appearance(chrome)
    voices.choose(THEMES[key].bank)
    app.tiles[key].set_active(True)
    put(chrome, alloy.header("Design preview", label("TEMPORARY PROFILE", role="edition")), alloy.rail())
    frame = box(role="workspace")
    chrome.pack_start(frame, True, True, 0)
    paper, inner = card(True, pad=14, role="paper")
    frame.pack_start(paper, True, True, 0)
    inner.pack_start(app.view, True, True, 0)
    footer = box(role="footer")
    put(footer, label("Preview only. Closing this window clears your changes here. Your desktop settings stay the same.",
                      wrap=True))
    put(chrome, footer)
    window.show_all()
    if args.check:
        assert app.key == key
        assert voices.CHOICE.is_relative_to(home)
        assert voices.selected() == THEMES[key].bank
        GLib.timeout_add(350, window.destroy)
    Gtk.main()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hearthav-preview-") as folder:
        preview(folder)
