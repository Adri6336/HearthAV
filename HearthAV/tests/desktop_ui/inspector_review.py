#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the GTK inspector in an isolated profile. Only fixed examples reach the drawer."""
import argparse
from pathlib import Path
import sys
from unittest.mock import patch

# This fixture installs a temporary HOME before importing any desktop modules.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from appearance_review import HOME, Gtk, desktop_appearance, read_contrast, settle, voices
import bash_drawer
import desktop_choices
from desktop_themes import THEMES, inspector_stylesheet

# These are display examples, never input to a shell, parser, watcher, or clipboard.
# Each theme sees exactly the same command, explanation and warning.
CASES = {
    "T0": ("read", "pwd && ls -lh Pictures/ && du -sh Pictures/",
           "Checks how much space your pictures use. No files change.", (
               "Shows the current folder.",
               "Lists the files in Pictures with their sizes.",
               "Reports the total space used by the Pictures folder.")),
    "T1": ("review", "mkdir -p Album\ncp -n lake.jpg pine.jpg Album/\nls -lh Album",
           "Copies two photos into an album, then lists its contents.", (
               "Creates the Album folder if it doesn’t exist yet.",
               "Copies lake.jpg and pine.jpg into Album. Keeps any files with the same names.",
               "Lists the pictures in Album with their file sizes.")),
    "T2": ("caution", "cp summer.jpg Album/cover.jpg",
           "This could replace your current album cover. Check the destination first.", (
               "Reads the photo named summer.jpg.",
               "Writes a copy to Album under the name cover.jpg.",
               "If cover.jpg already exists, its contents will be overwritten.")),
    "T3": ("danger", "./resize-album.sh",
           "This script would shrink the original photos. Verify every step before continuing.", (
               "Opens the local script resize-album.sh.",
               "Looks for photos in Album, including its subfolders.",
               "Replaces the originals with smaller copies. Lost image detail cannot be recovered.")),
    "T4": ("critical", "./reset-album.sh",
           "Don’t run this script. It would erase your photos and their backups.", (
               "Opens the local script reset-album.sh.",
               "Removes the photos in Album, including its subfolders.",
               "Deletes the backup copies as well. You may lose the entire collection.")),
    "unknown": ("incomplete", "./import-photos",
                "HearthAV couldn’t read this program. Its actions are unknown.", (
                    "Tries to start import-photos from the current folder.",
                    "The program could not be inspected. Check its source before you continue.")),
}


def render(drawer, tier):
    _, command, summary, steps = CASES[tier]
    badges = {}
    if tier == "T2":
        badges[steps[-1]] = ("CAUTION", "caution")
    elif tier in ("T3", "T4"):
        badges[steps[-1]] = ("HIGH RISK", "danger")
    drawer.loading(command)
    drawer.cleared(True)
    drawer.result(tier, steps, badges, tldr=summary)
    drawer.exact.set_expanded(True)
    settle(.09)
    assert drawer.heading.get_text() == bash_drawer.VERDICTS[tier][0]
    assert drawer.exact.get_accessible().get_description().startswith(drawer.heading.get_text())
    assert drawer.raw.get_text() == bash_drawer.safe_view(command)[0]
    assert len(drawer.steps.get_children()) == len(steps)
    assert drawer.copy.get_sensitive() and not drawer.verify.get_visible()
    if tier == "T1":
        assert drawer.raw_hint.get_visible() and drawer.raw.get_text().count("[LF]") == 2


def save_frame(drawer, folder, name):
    import cairo
    frame = drawer.frame
    width, height = frame.get_allocated_width(), frame.get_allocated_height()
    surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, width * 2, height * 2)
    surface.set_device_scale(2, 2)
    frame.draw(cairo.Context(surface))
    surface.write_to_png(str(folder / (name + ".png")))


def check_actions(drawer, tier):
    if tier not in ("T3", "T4"):
        return
    calls = []
    drawer.on_close = calls.append
    drawer.copy.clicked()
    assert not calls and drawer.verify.get_visible() and not drawer.copy.get_sensitive()
    drawer.verify.set_active(True)
    assert drawer.copy.get_sensitive()
    drawer.copy.clicked()
    assert calls == [True]
    drawer.discard.clicked()
    assert calls == [True, False]


def visible_labels(drawer, tier):
    labels = [drawer.heading, drawer.detail, drawer.note, drawer.discard.get_child(), drawer.copy.get_child()]
    if tier == "T1":
        # Pango colors the control markers separately. Check raw ink on the other examples.
        labels.append(drawer.raw_hint)
    else:
        labels.append(drawer.raw)
    for step in drawer.steps.get_children():
        number, text = step.get_children()
        labels += [number, *text.get_children()]
    return labels


def check_supplemental(drawer, host, contrast):
    """Stress the optional details, a failed clear, and the protected copy action."""
    drawer.loading("Example review")
    drawer.cleared(False)
    drawer.result("T4", ["This is a test."], cert_summary={"status": "expired", "is_expired": True},
                  blast_radius={"reversibility": "irreversible", "summary": "Changes cannot be undone."})
    drawer.copy.clicked()
    settle(.045)
    assert "Don’t paste" in drawer.note.get_text()
    assert drawer.verify.get_mapped() and not drawer.copy.get_sensitive()
    labels = [drawer.heading, drawer.detail, drawer.note, drawer.cert_title, drawer.cert_detail,
              drawer.blast_title, drawer.blast_detail, drawer.verify.get_child(), drawer.discard.get_child()]
    levels = read_contrast(host, labels) if contrast else []
    drawer.hide()
    return levels


def fit_actions(drawer, window):
    width, height = window.get_size()
    for target in (drawer.heading, drawer.note, drawer.copy, drawer.discard):
        x, y = target.translate_coordinates(window, 0, 0)
        assert 0 <= x < x + target.get_allocated_width() <= width
        assert 0 <= y < y + target.get_allocated_height() <= height
    assert drawer.view.get_allocated_height() > 0


def standalone_checks(contrast):
    """Keep one watcher-style window alive while preferences change elsewhere."""
    from gi.repository import Gdk
    wayland = "Wayland" in Gdk.Display.get_default().__gtype__.name
    drawer = bash_drawer.Drawer(wayland=wayland)
    try:
        for key in THEMES:
            desktop_choices.write(desktop_choices.THEME_PATH, key, THEMES)
            render(drawer, "T4")
            fit_actions(drawer, drawer.window)
            context = drawer.frame.get_style_context()
            assert context.has_class("skin-" + key)
            if contrast:
                read_contrast(drawer.window, [drawer.heading, drawer.detail, drawer.note, drawer.copy.get_child(),
                                              drawer.discard.get_child()])
            check_actions(drawer, "T4")
            desktop_choices.THEME_PATH.write_bytes(b"not-a-skin")
            assert context.has_class("skin-" + key)
            drawer.hide()
            drawer.unavailable()
            settle(.035)
            assert context.has_class("skin-classic")
            assert not drawer.copy.get_visible()
            drawer.hide()
        # Long uninterrupted text stays bounded. Ordinary short words use word wrap.
        drawer.loading("x" * (bash_drawer.PAGE_CHARS + 1))
        drawer.exact.set_expanded(True)
        assert len(drawer.raw.get_text()) == bash_drawer.PAGE_CHARS and drawer.next.get_sensitive()
        drawer.next.clicked()
        assert drawer.raw.get_text() == "x" and not drawer.next.get_sensitive()
        assert drawer.previous.get_sensitive()
        drawer.hide()
        print("standalone theme refresh, fallback and pagination OK", flush=True)
    finally:
        drawer.destroy()


def compact_checks(host, drawer, app):
    settings = Gtk.Settings.get_default()
    initial = settings.get_property("gtk-xft-dpi")
    try:
        for height, scale in ((540, 1), (800, 1.5)):
            settings.set_property("gtk-xft-dpi", int(96 * 1024 * scale))
            host.resize(round(418 * scale), height)
            settle(.09)
            for key in THEMES:
                app.tiles[key].set_active(True)
                render(drawer, "T3")
                fit_actions(drawer, host)
                assert host.get_size().height <= height
                assert drawer.frame.get_style_context().has_class("compact") == (height < 660)
                drawer.copy.clicked()
                settle(.04)
                assert drawer.verify.get_mapped()
                fit_actions(drawer, host)
                drawer.hide()
        print("compact and large text OK", flush=True)
    finally:
        settings.set_property("gtk-xft-dpi", initial)


def overlay_checks(options):
    host = Gtk.Window(decorated=False)
    host.set_name("hearth")
    host.set_default_size(418, 680)
    overlay = Gtk.Overlay()
    chrome = Gtk.Box()
    chrome.get_style_context().add_class("console")
    overlay.add(chrome)
    host.add(overlay)
    app = desktop_appearance.Appearance(chrome)
    host.show_all()
    drawer = bash_drawer.Drawer(overlay)
    try:
        for key in THEMES:
            app.tiles[key].set_active(True)
            assert not app.backdrop.get_active()
            ratios = []
            for tier, (name, *_) in CASES.items():
                render(drawer, tier)
                context = drawer.frame.get_style_context()
                assert context.has_class("skin-" + key)
                assert not context.has_class("wallpaper")
                assert sum(context.has_class("skin-" + k) for k in THEMES) == 1
                fit_actions(drawer, host)
                if options.capture:
                    save_frame(drawer, options.capture, ("neon" if key == "y2k" else key) + "-" + name)
                if options.contrast:
                    ratios.extend(read_contrast(host, visible_labels(drawer, tier)))
                check_actions(drawer, tier)
                drawer.hide()
                settle(.025)
            ratios.extend(check_supplemental(drawer, host, options.contrast))
            suffix = f", {len(ratios)} labels, minimum {min(ratios):.3f}" if ratios else ""
            print(f"{key}, {len(CASES)} verdicts and confirmations OK{suffix}", flush=True)
        compact_checks(host, drawer, app)
    finally:
        drawer.destroy()
        app.view.destroy()
        host.destroy()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--contrast", action="store_true")
    options = parser.parse_args()
    if options.capture:
        options.capture.mkdir(parents=True, exist_ok=True)
    Gtk.Settings.get_default().set_property("gtk-enable-animations", False)
    errors = []
    provider = Gtk.CssProvider()
    provider.connect("parsing-error", lambda _, section, exc: errors.append((section.get_start_line(), str(exc))))
    provider.load_from_data(bash_drawer.STYLE + inspector_stylesheet())
    assert not errors, errors
    with patch.object(voices, "play", side_effect=AssertionError("audio requested")), \
            patch.object(Gtk.Clipboard, "get", side_effect=AssertionError("clipboard requested")):
        standalone_checks(options.contrast)
        overlay_checks(options)


if __name__ == "__main__":
    try:
        main()
    finally:
        HOME.cleanup()
