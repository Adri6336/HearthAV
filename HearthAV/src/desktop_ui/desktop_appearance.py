# SPDX-License-Identifier: GPL-2.0-only
"""Per-user desktop appearance and sound controls, independent of protection drafts."""
from math import ceil
from pathlib import Path

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, GLib, Gtk, Pango

import alloy
import desktop_choices
from desktop_themes import ARTWORK, BACKDROPS, THEMES, scene_key, stylesheet
from desktop_widgets import box, button, label, put, scroll, set_class, style
import voices

THEME_PATH = Path.home() / ".config/hearthav/theme"
ART_PATH = THEME_PATH.with_name("artwork")
BACKDROP_PATH = THEME_PATH.with_name("backdrop")


def selected():
    return desktop_choices.read(THEME_PATH, THEMES, missing="classic", invalid="classic")


def _picture(key):
    if key not in THEMES:
        return None
    asset = alloy.ASSETS / f"scene-{key}.jpg"
    try:
        if not asset.is_symlink() and asset.is_file() and asset.stat().st_size <= 1_500_000:
            kind, width, height = GdkPixbuf.Pixbuf.get_file_info(str(asset))
            if kind and kind.get_name() == "jpeg" and 0 < width <= 1600 and 0 < height <= 640:
                return asset
    except (OSError, GLib.Error):
        pass
    return None


def scene_rules(key):
    """Keep just the current full-size image in GTK's style cache."""
    asset = _picture(key)
    if asset is None:
        return b""
    url = f'url("{asset.as_uri()}")'
    center = {"aero": "43%", "hifi": "19%", "classic": "53%", "xp": "72%"}.get(key, "50%")
    prefix = f"#hearth .console.art-{key}"
    return f"""
{prefix}.wallpaper {{
 background-image:linear-gradient(rgba(5,20,35,.06),rgba(12,12,38,.16)),{url};
 background-size:cover;background-position:center;
}}
{prefix} .screen .portrait {{
 background-image:{url};background-size:cover;background-position:{center} center;
 background-repeat:no-repeat;
}}
{prefix} .screen .portrait image {{opacity:0;}}
""".encode()


def style_data():
    return alloy.STYLE + stylesheet()


def _sample(key):
    """Decode a small crop only when the gallery first appears. Don't constrain window width."""
    frame = Gtk.Overlay()
    frame.add(style(Gtk.Box(), "sample"))
    image = Gtk.Image()
    frame.add_overlay(image)
    frame.set_overlay_pass_through(image, True)
    thumb = last = None

    def draw(widget, *_):
        nonlocal thumb, last
        width, height = widget.get_allocated_width(), widget.get_allocated_height()
        if not widget.get_mapped() or (width, height) == last or min(width, height) < 2:
            return
        last = width, height
        if thumb is None:
            path = _picture(key)
            if path is None:
                return
            try:
                thumb = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(path), 520, 208, True)
            except (GLib.Error, OSError):
                return
        w, h = thumb.get_width(), thumb.get_height()
        scale = max(width / w, height / h)
        wide, tall = ceil(w * scale), ceil(h * scale)
        result = thumb.scale_simple(wide, tall, GdkPixbuf.InterpType.BILINEAR)
        image.set_from_pixbuf(result.new_subpixbuf((wide - width) // 2, (tall - height) // 2, width, height))

    frame.connect("map", draw)
    frame.connect("size-allocate", draw)
    return frame


def _selector(title, choices, width):
    widget = Gtk.ComboBoxText()
    for key, value in choices.items():
        widget.append(key, value)
    cell = widget.get_cells()[0]
    cell.set_property("ellipsize", Pango.EllipsizeMode.END)
    cell.set_property("width-chars", width)
    widget.get_accessible().set_name(title)
    field = box(True, 5)
    name = label(title, role="field")
    name.set_mnemonic_widget(widget)
    put(field, name, widget)
    return field, widget


def _bank_name(key):
    return voices.BANKS[key].partition("·")[0].strip()


class SoundControls:
    """A single set of controls for desktop events. Previews are always opt-in."""

    def __init__(self):
        self.view = box(True, 13)
        self.syncing = False
        row = box(gap=10)
        bank, self.bank = _selector("Main sound bank", voices.BANKS, 19)
        level, self.level = _selector("Play automatically", voices.LEVELS, 15)
        volume, self.volume = _selector("Volume", voices.VOLUMES, 4)
        for field in (bank, level):
            row.pack_start(field, True, True, 0)
        put(row, volume)
        self.scope = alloy.Scope(artwork=True)
        title = box()
        self.family = label(role="tag")
        self.index = label(role="edition")
        title.pack_start(label("Event sounds", role="smallhead"), True, True, 0)
        put(title, self.family, self.index)
        controls = box(gap=10)
        event, self.cue = _selector("Event", voices.CUES, 16)
        instrument, self.override = _selector("Sound for this event", voices.EVENT_BANKS, 17)
        self.play = button("▶  Play", self.preview, True)
        self.play.set_valign(Gtk.Align.END)
        self.play.set_size_request(92, -1)
        controls.pack_start(event, True, True, 0)
        controls.pack_start(instrument, True, True, 0)
        put(controls, self.play)
        self.note = label(wrap=True, role="muted")
        put(self.view, row, Gtk.Separator(), title, controls, self.scope.view, self.note)
        self.cue.set_active_id("activate")
        self.settings = {
            self.bank: voices.choose, self.level: voices.choose_level, self.volume: voices.choose_volume,
            self.override: lambda value: voices.choose_event(self.cue.get_active_id(), value),
        }
        for control in (*self.settings, self.cue):
            control.connect("changed", self.changed)
        self.view.connect("map", lambda *_: self.sync())
        self.view.connect("unmap", lambda *_: self.stop())

    def stop(self):
        self.scope.stop()
        self.play.set_label("▶  Play")
        self.play.get_accessible().set_name("Play sound preview")

    def preview(self, *_):
        if self.scope.handle:
            self.stop()
            self.note.set_text("Preview stopped.")
            return

        def finished(ok):
            self.stop()
            self.note.set_text("Played " + self.cue.get_active_text() + "." if ok else
                               "Preview unavailable. Check audio output or try again after any alert finishes.")

        self.note.set_text("Playing " + self.cue.get_active_text() + "…")
        self.play.set_label("■  Stop")
        self.play.get_accessible().set_name("Stop sound preview")
        self.scope.play(finished)

    def changed(self, control):
        if self.syncing or control.get_active_id() is None:
            return
        error = False
        if control in self.settings:
            try:
                self.settings[control](control.get_active_id())
            except (OSError, ValueError):
                error = True
        self.sync()
        if error:
            self.note.set_text("Couldn’t save the sound setting. Check the permissions on ~/.config/hearthav.")

    def sync(self):
        """Refresh after a save, a failed write or a change on the other tab."""
        self.stop()
        cue = self.cue.get_active_id()
        main, level, volume = voices.selected(), voices.selected_level(), voices.selected_volume()
        self.syncing = True
        try:
            self.bank.set_active_id(main)
            self.level.set_active_id(level)
            self.volume.set_active_id(volume)
            self.override.set_active_id(voices.selected_event(cue))
            for control in (*self.settings, self.cue):
                control.set_tooltip_text(control.get_active_text())
        finally:
            self.syncing = False
        self.index.set_text(f"{self.cue.get_active() + 1:02d} / {len(voices.CUES)}")
        family, tone = voices.family(cue)
        self.family.set_text(family)
        alloy.tone(self.family, tone)
        bank = voices.event_bank(cue)
        self.play.set_sensitive(bank != "off")
        self.scope.load(bank, cue, volume)
        if main == "off":
            message = "The main bank is silent. Choose another bank to enable sounds and previews."
        elif bank == "off":
            message = "This event is muted. Select “Use main bank” to restore its sound."
        elif not voices.cue_allowed(cue):
            message = "This event only plays when you preview it. Visual alerts stay on."
        else:
            message = "Changes save automatically. Visual alerts stay on."
        self.note.set_text(message)


class Appearance:
    """Own the gallery and switch one class on the desktop, never on the installer or dialogs."""

    def __init__(self, chrome):
        self.chrome = chrome
        sheet = Gtk.CssProvider()
        sheet.load_from_data(style_data())
        screen = chrome.get_screen()
        self.photo_sheet = Gtk.CssProvider()
        self.photo_rules = b""
        for provider in (sheet, self.photo_sheet):
            Gtk.StyleContext.add_provider_for_screen(screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
            chrome.connect("destroy", lambda _, p=provider: Gtk.StyleContext.remove_provider_for_screen(screen, p))
        chrome.connect("size-allocate", self.check_size)
        self.key = selected()
        self.scene = None
        self.syncing = False
        style(chrome, "skin-" + self.key)
        self.view = box(True, 12, "appearance")
        self.tabs = Gtk.Stack()
        self.tabs.set_homogeneous(False)
        self.sounds = SoundControls()
        self.tabs.add_titled(scroll(self.gallery()), "themes", "Themes")
        self.tabs.add_titled(scroll(self.sounds.view), "sounds", "Sound effects")
        switcher = Gtk.StackSwitcher()
        switcher.set_stack(self.tabs)
        for control in switcher.get_children():
            style(control, "tab")
        title = box()
        title.pack_start(label("Appearance", role="heading"), True, True, 0)
        put(title, switcher)
        put(self.view, title)
        self.view.pack_start(self.tabs, True, True, 0)

    @staticmethod
    def check_size(chrome, allocation):
        compact = allocation.height < 650 or allocation.width < 850
        if chrome.get_style_context().has_class("compact") != compact:
            set_class(chrome, "compact", compact)

    def show_sounds(self):
        self.tabs.set_visible_child_name("sounds")
        self.sounds.bank.grab_focus()

    def gallery(self):
        page = box(True, 10)
        self.note = label("Choose a theme to apply it now. Your sound settings stay the same.",
                          wrap=True, role="muted")
        columns = 4
        grid = Gtk.Grid(column_spacing=11, row_spacing=10, column_homogeneous=True)
        group = None
        self.tiles = {}
        for i, (key, theme) in enumerate(THEMES.items()):
            tile = style(Gtk.RadioButton.new_from_widget(group), "theme-tile")
            tile.set_mode(False)
            group = tile
            tile.set_tooltip_text(theme.description)
            tile.get_accessible().set_name(theme.name)
            tile.get_accessible().set_description(theme.description)
            content = box(True, 0)
            sample = _sample(key)
            caption = box(gap=4, pad=5)
            # Keep “Hi-Fi” together when a narrow tile needs two lines.
            caption.pack_start(label(theme.name.replace("-", "‑"), wrap=True), True, True, 0)
            put(caption, label("✓", role="tick"))
            put(content, sample, caption)
            tile.add(content)
            # Give the final landscape any spare columns in the last row.
            row, column = divmod(i, columns)
            span = columns - column if i == len(THEMES) - 1 else 1
            grid.attach(tile, column, row, span, 1)
            tile.set_active(key == self.key)
            self.tiles[key] = tile
        for key, tile in self.tiles.items():
            tile.connect("toggled", self.change_theme, key)
        self.current = label(wrap=True, role="smallhead")
        self.pair = button("", self.match)
        footer = box(gap=8, role="pairing")
        footer.pack_start(self.current, True, True, 0)
        put(footer, self.pair, button("Edit sounds…", lambda *_: self.show_sounds()))
        put(page, self.note, grid, self.art_controls(), footer)
        page.connect("map", lambda *_: self.update_pairing())
        self.update_pairing()
        return page

    def art_controls(self):
        row = box(gap=8)
        self.artwork = Gtk.ComboBoxText()
        for key, title in ARTWORK.items():
            self.artwork.append(key, title)
        self.artwork.get_accessible().set_name("Artwork")
        self.artwork.set_tooltip_text("Use the theme’s own artwork or keep a favorite across themes.")
        self.enlarge = style(Gtk.Button.new_from_icon_name("view-fullscreen-symbolic", Gtk.IconSize.BUTTON),
                             "art-view")
        self.enlarge.get_accessible().set_name("View artwork")
        self.enlarge.set_tooltip_text("View artwork")
        self.enlarge.connect("clicked", self.view_art)
        self.backdrop = Gtk.CheckButton.new_with_label("Use as background")
        self.backdrop.set_tooltip_text("Show the picture behind the panels in the security center.")
        put(row, label("Artwork", role="field"), self.artwork, self.enlarge)
        row.pack_end(self.backdrop, False, False, 0)
        self.artwork.connect("changed", self.change_art)
        self.backdrop.connect("toggled", self.change_art)
        self.sync_art()
        return row

    def sync_art(self):
        art = desktop_choices.read(ART_PATH, ARTWORK, missing="match", invalid="shield")
        default = "off" if self.key in ("classic", "desk98") else "on"
        backdrop = desktop_choices.read(BACKDROP_PATH, BACKDROPS, missing=default, invalid="off")
        scene = scene_key(self.key, art)
        if self.scene and self.scene != scene:
            set_class(self.chrome, "art-" + self.scene, False)
        self.scene = scene
        rules = scene_rules(self.scene)
        if rules != self.photo_rules:
            try:
                self.photo_sheet.load_from_data(rules)
            except GLib.Error:
                rules = b""
                self.photo_sheet.load_from_data(rules)
            self.photo_rules = rules
        visible = bool(rules)
        set_class(self.chrome, "art-" + self.scene, visible)
        set_class(self.chrome, "wallpaper", visible and backdrop == "on")
        self.syncing = True
        try:
            self.artwork.set_active_id(art)
            self.backdrop.set_active(visible and backdrop == "on")
            self.backdrop.set_sensitive(visible)
            self.enlarge.set_sensitive(visible)
        finally:
            self.syncing = False

    def change_art(self, control):
        if self.syncing:
            return
        try:
            if control is self.artwork:
                desktop_choices.write(ART_PATH, control.get_active_id(), ARTWORK)
            else:
                desktop_choices.write(BACKDROP_PATH, "on" if control.get_active() else "off", BACKDROPS)
        except (OSError, ValueError):
            self.note.set_text("Couldn’t save artwork. Check the permissions on ~/.config/hearthav.")
        else:
            self.note.set_text("Artwork saved. Choose “Match theme” to follow the selected theme.")
        self.sync_art()

    def view_art(self, *_):
        window = self.chrome.get_toplevel()
        monitor = window.get_display().get_monitor_at_window(window.get_window())
        area = monitor.get_workarea() if monitor else window.get_allocation()
        path = _picture(self.scene)
        if path is None:
            self.note.set_text("This artwork is unavailable.")
            return
        try:
            picture = GdkPixbuf.Pixbuf.new_from_file_at_scale(
                str(path), min(1600, int(area.width * .9)), int(area.height * .75), True)
        except (GLib.Error, OSError):
            self.note.set_text("This artwork is unavailable.")
            return
        dialog = Gtk.Dialog(title=ARTWORK[self.scene], transient_for=window, destroy_with_parent=True)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        dialog.connect("response", lambda item, *_: item.destroy())
        dialog.get_content_area().add(Gtk.Image.new_from_pixbuf(picture))
        dialog.show_all()

    def update_pairing(self):
        main, companion = voices.selected(), THEMES[self.key].bank
        previews_only = voices.selected_level() == "silent"
        if main == "off":
            self.current.set_text("Sounds off")
        else:
            mode = "Previews only" if previews_only else "Main bank"
            self.current.set_text(f"{mode} · {_bank_name(main)}")
        enable = main == "off" and not previews_only
        action = "Turn on " if enable else "Use "
        if main == companion:
            action = "Using "
        self.pair.set_label(action + _bank_name(companion))
        self.pair.set_sensitive(main != companion)
        self.pair.set_tooltip_text("Use the matching main bank. Keep volume, alert level and individual event choices.")

    def match(self, *_):
        try:
            voices.choose(THEMES[self.key].bank)
        except (OSError, ValueError):
            self.note.set_text("Couldn’t save sounds. Check the permissions on ~/.config/hearthav.")
        else:
            self.note.set_text("Main sound bank saved. Your alert level, volume and event choices are unchanged.")
        self.update_pairing()

    def change_theme(self, tile, key):
        if not tile.get_active() or key == self.key:
            return
        try:
            desktop_choices.write(THEME_PATH, key, THEMES)
        except (OSError, ValueError):
            self.tiles[self.key].set_active(True)
            self.note.set_text("Couldn’t save the theme. Check the permissions on ~/.config/hearthav.")
            return
        self.chrome.get_style_context().remove_class("skin-" + self.key)
        self.key = key
        style(self.chrome, "skin-" + key)
        self.sync_art()
        self.note.set_text(THEMES[key].description + "  Sound settings are unchanged.")
        self.update_pairing()
