#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Render and exercise the real desktop with isolated settings and synthetic status."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import Mock, patch

# Run as a subprocess. The runtime takes its paths from HOME when imported.
HOME = tempfile.TemporaryDirectory()
os.environ.update(HOME=HOME.name, XDG_CONFIG_HOME=HOME.name + "/.config",
                  XDG_STATE_HOME=HOME.name + "/state", XDG_DATA_HOME=HOME.name + "/data",
                  XDG_CACHE_HOME=HOME.name + "/cache", XDG_SESSION_TYPE="x11",
                  XDG_CURRENT_DESKTOP="", NO_AT_BRIDGE="1")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import desktop
import desktop_appearance
from desktop_themes import THEMES
from desktop import Gtk, voices


def settle(seconds=.12):
    until = time.monotonic() + seconds
    while time.monotonic() < until or Gtk.events_pending():
        Gtk.main_iteration_do(False)
        time.sleep(.002)


def fixture(window, status="active"):
    state = {
        "active": status != "manual", "engine": "1.4", "signatures": 4200000,
        "db_time": int(time.time()), "phase": "Monitoring", "folders": ["Downloads"],
        "audit": {"valid": True}, "counts": {"checked": 1246},
        "protections": {"watch_processes": True}, "rescue_status": ("Optional", None, "Optional"),
        "unified": {"mode": "lsm", "profile": "off"},
    }
    latest = []
    if status == "attention":
        state["attention_counts"] = {"review": 2}
        latest.append((state["db_time"], "review", "Example archive.zip", "Sample review", None))
    if status == "critical":
        state["attention_counts"] = {"match": 1}
        latest.append((state["db_time"], "match", "Example file", "Sample alert", None))
    flags = window.safe_list.get_active(), window.limits.get_active()
    window.apply_status(flags, [], latest, state, "alert" if status == "critical" else "portable",
                        False, attention_only=window.needs_attention.get_active())


def open_window(options):
    window = desktop.Window()
    window.resize(*options.size)
    window.show_all()
    fixture(window)
    settle()
    width, height = window.get_size()
    assert width <= options.size[0] and height <= options.size[1], (width, height, options.size)
    return window


def snapshot(window, options, key, page):
    name = f"{key}-{page}"
    settle(.25)
    width, height = window.get_size()
    print(name, width, height, "theme", window.appearance.key, flush=True)
    import cairo
    target = cairo.ImageSurface(cairo.FORMAT_ARGB32, width, height)
    window.draw(cairo.Context(target))
    target.write_to_png(str(options.capture / (name + ".png")))


def capture(options):
    options.capture.mkdir(parents=True, exist_ok=True)
    window = open_window(options)
    try:
        app = window.appearance
        for key in options.themes:
            fixture(window)
            voices.choose(THEMES[key].bank)
            window.show_page("Appearance")
            app.tabs.set_visible_child_name("themes")
            app.tiles[key].set_active(True)
            app.update_pairing()
            for page in options.pages:
                if page in ("active", "critical", "attention", "manual"):
                    window.show_page("Overview")
                    fixture(window, page)
                elif page in ("themes", "sounds"):
                    window.show_page("Appearance")
                    app.tabs.set_visible_child_name(page)
                    if page == "sounds":
                        app.sounds.sync()
                        app.sounds.cue.set_active_id("scan-finished")
                else:
                    window.show_page(page.replace("_", " "))
                snapshot(window, options, key, page)
    finally:
        window.destroy()


def profile(options):
    """Track resident memory across repeated switches without assigning a portable threshold."""
    def sample(stage):
        stats = Path("/proc/self/status").read_text().splitlines()
        rss = next(row.split()[1] for row in stats if row.startswith("VmRSS:"))
        print(stage, rss, sep=",", flush=True)

    print("stage,resident_kib")
    sample("imports")
    window = open_window(options)
    try:
        sample("overview")
        window.show_page("Appearance")
        settle(.4)
        sample("gallery")
        for cycle in range(6):
            for tile in window.appearance.tiles.values():
                tile.set_active(True)
                settle(.06)
                window.show_page("Overview")
                settle(.15)
                window.show_page("Appearance")
                settle(.06)
            sample(f"pass-{cycle + 1}")
    finally:
        window.destroy()


def fits(window, *controls):
    """A horizontal scrollbar in the outside viewport must never be needed for these controls."""
    for control in controls:
        assert control.get_mapped(), (control.get_name(), "not mapped")
        x, y = control.translate_coordinates(window, 0, 0)
        right = x + control.get_allocated_width()
        assert x >= 0 and right <= window.get_allocated_width(), (
            control.get_accessible().get_name(), x, right, window.get_size())
        if isinstance(control, Gtk.Label):
            assert not control.get_layout().is_ellipsized(), control.get_text()


def verify_waveform(scope, key, bank="light"):
    deadline = time.monotonic() + 3
    while scope.signal is None and time.monotonic() < deadline:
        settle(.02)
    assert scope.signal, scope.status.get_text()
    image = scope.signal[0]
    data = image.get_pixels()
    assert image.get_n_channels() == 4
    actual = next(data[i:i+3] for i in range(0, len(data), 4) if data[i+3] == 255)
    classic = "#ffacaa" if bank == "light" else "#ff9858"
    expected = classic if key == "classic" else THEMES[key].colors.light
    assert actual == bytes.fromhex(expected[1:]), (key, actual.hex(), expected)


def read_contrast(window, widgets):
    """Compare computed GTK text colors to actual backdrop pixels under the Pango ink boxes."""
    import cairo
    from test_desktop_themes import contrast

    # Hide only the ink. A count badge draws its own background, which must
    # remain in the frame when measuring the pixels behind the number.
    mask = Gtk.CssProvider()
    mask.load_from_data(b"label { color:transparent; text-shadow:none; }")
    items = []
    try:
        for widget in widgets:
            assert widget.get_mapped() and widget.get_opacity() == 1.
            ink = widget.get_style_context().get_color(widget.get_state_flags())
            assert ink.alpha == 1.
            color = "#" + "".join("%02x" % round(v * 255) for v in (ink.red, ink.green, ink.blue))
            origin, layout = widget.get_allocation(), widget.get_layout_offsets()
            left, top = widget.translate_coordinates(window, layout.x - origin.x, layout.y - origin.y)
            bounds = widget.get_layout().get_pixel_extents()[0]
            items.append((widget, color, left + bounds.x, top + bounds.y, bounds.width, bounds.height))
            widget.get_style_context().add_provider(mask, Gtk.STYLE_PROVIDER_PRIORITY_USER + 1)
        settle(.04)
        width, height = window.get_size()
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, width, height)
        window.draw(cairo.Context(surface))
        pixels, stride = surface.get_data(), surface.get_stride()
        ratios = []
        for widget, color, x, y, w, h in items:
            assert 0 <= x < x + w <= width and 0 <= y < y + h <= height, (widget.get_text(), x, y, w, h)
            colors = set()
            for row in range(y, y + h):
                start = row * stride + x * 4
                for i in range(start, start + w * 4, 4):
                    colors.add(int.from_bytes(pixels[i:i + 4], sys.byteorder) & 0xffffff)
            ratio = min(contrast(color, f"#{rgb:06x}") for rgb in colors)
            assert ratio >= 4.5, (widget.get_text(), color, ratio)
            ratios.append(ratio)
        return ratios
    finally:
        for widget, *_ in items:
            widget.get_style_context().remove_provider(mask)


def verify_offline(window, key):
    """Catch a pale legacy card behind light labels in either dark theme."""
    window.show_page("Offline scan")
    card = window.offline.rescue_card
    heading = card.get_children()[0].get_children()[0]
    description = window.offline.rescue_desc
    scroll = window.stack.get_visible_child()
    ratios = []
    for selected in (False, True):
        desktop.set_class(card, "selected", selected)
        settle(.04)
        adjustment = scroll.get_vadjustment()
        _, y = card.translate_coordinates(window.offline.view, 0, 0)
        adjustment.set_value(y - (adjustment.get_page_size() - card.get_allocated_height()) / 2)
        settle(.04)
        fits(window, heading, description)
        ratios.extend(read_contrast(window, (heading, description)))
    print(f"{key}, {len(ratios)} offline labels, minimum contrast {min(ratios):.3f}", flush=True)


def verify_activity(window):
    """The filters and every action must fit, including the last action in each group."""
    fits(window, window.activity, window.activity_scope, window.activity_search, window.limits,
         window.needs_attention, window.all_activity, window.safe_list, window.inspect,
         window.deep_probe_btn, window.activity_export, window.isolate, window.allow,
         window.dismiss_btn, window.restore_btn)
    for group in ((window.inspect, window.deep_probe_btn, window.activity_export),
                  (window.isolate, window.allow, window.dismiss_btn, window.restore_btn)):
        right = 0
        for button in group:
            x, y = button.translate_coordinates(window, 0, 0)
            assert x >= right and button.get_allocated_width() >= button.get_preferred_width().minimum_width
            assert y == group[0].translate_coordinates(window, 0, 0)[1]
            right = x + button.get_allocated_width()


def verify_reflow(window):
    """Resize the same Activity page in both directions with keyboard focus and text."""
    original = window.get_size()
    window.show_page("Activity")
    window.activity_search.set_text("sample")
    window.activity_search.grab_focus()
    for width, height, wrapped in ((800, 600, True), (1440, 900, False), (800, 600, True)):
        window.resize(width, height)
        settle(.16)
        verify_activity(window)
        first = window.inspect.translate_coordinates(window, 0, 0)[1]
        second = window.isolate.translate_coordinates(window, 0, 0)[1]
        assert (second > first) == wrapped, (width, first, second)
        assert window.activity_search.get_text() == "sample"
        assert window.get_focus() == window.activity_search
    window.activity_search.set_text("")
    window.resize(*original)
    settle(.16)


def verify_theme(window, key, measure):
    app = window.appearance
    window.nav["Appearance"].clicked()
    app.tabs.set_visible_child_name("themes")
    settle(.055)
    saved = window.saved_settings.copy()
    draft, dirty = window.draft(), window.dirty
    sound_before = (voices.selected(), voices.selected_level(), voices.selected_volume())
    # Simulate a running scan while choosing a skin on a different page.
    window.update_scan_progress(None)
    window.update_scan_progress(61, "Scanning example folder…")
    tile = app.tiles[key]
    tile.grab_focus()
    tile.clicked()
    settle(.12)
    assert window.get_focus() == tile
    fits(window, window.footer_progress)
    assert window.footer_progress.get_text() == "61%"
    assert window.footer_progress.get_fraction() == .61
    window.footer_progress.hide()
    window.scan_progress_box.hide()
    settle(.04)
    assert tile.get_active() and sum(t.get_active() for t in app.tiles.values()) == 1
    assert app.key == desktop_appearance.selected() == key
    assert app.scene == key
    assert not app.backdrop.get_active() and not app.chrome.get_style_context().has_class("wallpaper")
    assert not desktop_appearance.BACKDROP_PATH.exists()
    assert app.chrome.get_style_context().has_class("skin-" + key)
    assert tile.get_accessible().get_name() == THEMES[key].name
    sample, _caption = tile.get_child().get_children()
    picture, = [item for item in sample.get_children() if isinstance(item, Gtk.Image)]
    assert picture.get_allocated_height() >= 65
    assert picture.get_pixbuf() and picture.get_pixbuf().get_width() == sample.get_allocated_width()
    assert (voices.selected(), voices.selected_level(), voices.selected_volume()) == sound_before
    assert window.draft() == draft and window.dirty == dirty
    assert window.saved_settings == saved
    fits(window, *app.tiles.values(), window.nav["Appearance"], app.artwork,
         app.enlarge, app.backdrop, app.pair)
    # At the base text size even the small gallery should fit without scrolling.
    if Gtk.Settings.get_default().get_property("gtk-xft-dpi") == 96 * 1024:
        panel = app.tabs.get_visible_child()
        for adjustment in (panel.get_hadjustment(), panel.get_vadjustment()):
            assert adjustment.get_upper() <= adjustment.get_page_size(), (
                key, window.get_size(), adjustment.get_upper(), adjustment.get_page_size())
    app.show_sounds()
    settle(.08)
    sound = app.sounds
    fits(window, sound.bank, sound.level, sound.volume, sound.cue, sound.override, sound.play)
    assert sound.scope.selection[:3] == (voices.event_bank("activate"), "activate", sound_before[2])
    verify_waveform(sound.scope, key)
    window.show_page("Overview")
    ratios = []
    for mode, name in (("active", "calm"), ("manual", "calm"), ("attention", "caution"), ("critical", "critical")):
        fixture(window, mode)
        settle(.07)
        assert window.hero.get_style_context().has_class(name), (key, mode, window.title_line.get_text())
        assert window.checklist.get_visible() == (mode == "critical")
        assert window.signal.get_text() and window.lamp.get_accessible().get_name()
        fits(window, window.title_line, window.signal, window.sub, *window.actions[:3])
        if mode == "manual":
            assert "MANUAL MODE" in window.signal.get_text()
            assert "Manual scans only" in window.title_line.get_text()
            assert not window.metrics.get_visible()
        if mode == "critical":
            assert "Critical" in window.title_line.get_text()
            assert "ACTION REQUIRED" in window.signal.get_text()
            assert "Urgent alert" in window.attention.get_text()
            assert window.alert_count.get_visible() and window.alert_count.get_text() == "1"
            assert window.first_step.get_text() and window.crisis_recovery.get_sensitive()
            fits(window, window.first_step, window.crisis_review, window.crisis_recovery)
        if measure:
            advice = window.first_step if mode == "critical" else window.hero_hint
            ratios.extend(read_contrast(window, (window.title_line, window.signal, window.sub, advice)))
    if ratios:
        print(f"{key}, {len(ratios)} rendered labels, minimum contrast {min(ratios):.3f}", flush=True)
        verify_offline(window, key)
    window.nav["Activity"].clicked()
    settle(.07)
    verify_activity(window)
    if measure:
        counts = []
        for mode in ("attention", "critical"):
            fixture(window, mode)
            settle(.04)
            assert window.nav["Activity"].get_style_context().has_class("current")
            assert window.alert_count.get_visible()
            counts.extend(read_contrast(window, (window.alert_count,)))
        print(f"{key}, {len(counts)} selected alert counts, minimum contrast {min(counts):.3f}", flush=True)
    assert window.draft() == draft and window.dirty == dirty


def verify_keys(window):
    """Move across both rows using GTK's focus actions, then activate a choice."""
    window.show_page("Appearance")
    app = window.appearance
    app.tabs.set_visible_child_name("themes")
    app.tiles["classic"].grab_focus()
    settle(.08)
    start = app.key
    for direction, key in (("RIGHT", "aero"), ("RIGHT", "y2k"), ("RIGHT", "desk98"),
                           ("DOWN", "xp"), ("LEFT", "hifi"), ("LEFT", "tangerine"), ("UP", "classic")):
        window.emit("move-focus", getattr(Gtk.DirectionType, direction))
        settle(.03)
        assert window.get_focus() == app.tiles[key]
        assert app.key == start
    assert window.get_focus().activate()
    settle(.35)
    assert app.key == "classic"


def verify_art(window):
    app = window.appearance
    window.show_page("Appearance")
    app.tabs.set_visible_child_name("themes")
    settle(.06)
    app.artwork.set_active_id("aero")
    app.tiles["hifi"].set_active(True)
    assert app.key == "hifi" and app.scene == "aero"
    assert not app.backdrop.get_active() and not desktop_appearance.BACKDROP_PATH.exists()
    app.backdrop.set_active(True)
    assert app.chrome.get_style_context().has_class("wallpaper")
    for key in THEMES:
        app.tiles[key].set_active(True)
        assert app.backdrop.get_active() and app.chrome.get_style_context().has_class("wallpaper")
        assert app.scene == "aero"
    app.tiles["hifi"].set_active(True)
    app.enlarge.clicked()
    settle(.05)
    preview, = [item for item in Gtk.Window.list_toplevels()
                if isinstance(item, Gtk.Dialog) and item.get_transient_for() is window]
    assert preview.get_visible()
    preview.response(Gtk.ResponseType.CLOSE)
    app.artwork.set_active_id("shield")
    assert not app.enlarge.get_sensitive() and not app.backdrop.get_sensitive()
    assert not app.chrome.get_style_context().has_class("wallpaper")
    app.artwork.set_active_id("match")
    assert app.scene == "hifi"
    assert app.backdrop.get_active() and app.chrome.get_style_context().has_class("wallpaper")
    with tempfile.TemporaryDirectory() as folder, patch.object(desktop_appearance.alloy, "ASSETS", Path(folder)):
        link = Path(folder, "scene-classic.jpg")
        link.symlink_to(Path(__file__).resolve().parents[2] / "system/scene-classic.jpg")
        assert not desktop_appearance.scene_rules("classic")
        for missing in (True, False):
            if not missing:
                Path(folder, "scene-hifi.jpg").write_bytes(b"invalid image")
            app.sync_art()
            assert not app.photo_rules and not app.enlarge.get_sensitive()
            assert not app.chrome.get_style_context().has_class("art-hifi")
    app.sync_art()
    assert app.photo_rules and app.enlarge.get_sensitive()
    app.backdrop.set_active(False)
    old = app.key
    with patch.object(desktop_appearance.desktop_choices, "write", side_effect=OSError("not writable")):
        app.tiles["aero"].clicked()
        assert app.tiles[old].get_active() and app.key == old
        assert sum(t.get_active() for t in app.tiles.values()) == 1
        app.artwork.set_active_id("y2k")
        assert app.artwork.get_active_id() == "match" and app.scene == old
        app.backdrop.set_active(True)
        assert not app.backdrop.get_active()
        app.match()
        assert "save" in app.note.get_text()
    assert desktop_appearance.selected() == old


def verify_combinations(window):
    """Check every main choice in the real panel. Wait for each decoded waveform to settle."""
    app = window.appearance
    sound = app.sounds
    before = window.draft(), window.dirty
    pairs = 0
    for name, tile in app.tiles.items():
        app.tabs.set_visible_child_name("themes")
        tile.set_active(True)
        app.show_sounds()
        settle(.05)
        for bank in voices.BANKS:
            sound.bank.set_active_id(bank)
            assert app.key == name == desktop_appearance.selected()
            assert sound.scope.selection[:3] == (bank, "activate", "100")
            if bank == "off":
                assert not sound.play.get_sensitive() and sound.scope.signal is None
            else:
                verify_waveform(sound.scope, name, bank)
                assert sound.play.get_sensitive()
                pairs += 1
        assert before == (window.draft(), window.dirty)
    sound.bank.set_active_id("light")
    assert pairs == 56
    print(f"{pairs} theme and bank pairs plus all seven silent cases OK", flush=True)


def verify_sound(window):
    window.open_sounds()
    sound = window.appearance.sounds
    settle(.12)
    assert sound.play.get_sensitive()
    for bank in voices.BANKS:
        sound.bank.set_active_id(bank)
        assert voices.selected() == bank
        assert sound.play.get_sensitive() == (bank != "off")
    sound.bank.set_active_id("dew")
    sound.level.set_active_id("critical")
    sound.volume.set_active_id("50")
    sound.cue.set_active_id("match")
    sound.override.set_active_id("flash")
    settle(.2)
    assert sound.scope.signal and sound.scope.selection[:3] == ("flash", "match", "50")
    assert sound.family.get_style_context().has_class("danger")
    assert voices.event_bank("match") == "flash" and voices.event_bank("activate") == "dew"
    peak = voices.waveform("flash", "match", volume="50")[2]
    assert sound.scope.peak.get_text() == f"PEAK {peak:.1f} dBFS"
    sound.cue.set_active_id("scan-start")
    assert sound.override.get_active_id() == "default"
    assert "preview" in sound.note.get_text()
    sound.override.set_active_id("off")
    assert not sound.play.get_sensitive()
    sound.cue.set_active_id("match")
    sound.bank.set_active_id("off")
    assert not sound.play.get_sensitive() and sound.scope.selection[0] == "off"
    window.appearance.tabs.set_visible_child_name("themes")
    window.appearance.tiles["desk98"].clicked()
    assert voices.selected() == "off"
    assert window.appearance.pair.get_label() == "Turn on Dial Tone"
    window.appearance.match()
    assert (voices.selected(), voices.selected_volume(), voices.selected_level()) == ("dial", "50", "critical")
    with patch.object(voices, "play") as player:
        window.appearance.tiles["xp"].clicked()
        assert voices.selected() == "dial"
        assert window.appearance.pair.get_label() == "Use Daybreak"
        window.appearance.pair.clicked()
        assert (voices.selected(), voices.selected_volume(), voices.selected_level()) == ("daybreak", "50", "critical")
        player.assert_not_called()
        assert window.appearance.pair.get_label() == "Using Daybreak" and not window.appearance.pair.get_sensitive()
    assert voices.event_bank("match") == "flash"
    assert voices.event_bank("scan-start") == "off"
    window.open_sounds()
    settle(.09)
    with patch.object(desktop_appearance.desktop_choices, "write", side_effect=ValueError):
        for control, changed in ((sound.bank, "jelly"), (sound.level, "silent"),
                                 (sound.volume, "25"), (sound.override, "off")):
            expected = control.get_active_id()
            control.set_active_id(changed)
            assert control.get_active_id() == expected and "save" in sound.note.get_text()
    sound.level.set_active_id("silent")
    assert sound.play.get_sensitive() and not voices.cue_allowed("match")
    window.appearance.update_pairing()
    assert "Previews only" in window.appearance.current.get_text()
    with patch.object(voices, "play", return_value=voices.Preview()) as player:
        handle = player.return_value
        sound.play.clicked()
        assert sound.scope.handle is handle
        assert player.call_args.args == ("match",) and player.call_args.kwargs["preview"]
        window.show_page("Protection")
        settle(.04)
        assert handle.cancelled and sound.scope.handle is None
    window.open_sounds()
    settle(.04)
    with patch.object(voices, "play", return_value=None):
        sound.play.clicked()
        assert "unavailable" in sound.note.get_text()
    assert window.dirty
    assert {p.name for p in desktop_appearance.THEME_PATH.parent.iterdir()} <= {
        "theme", "artwork", "backdrop", "sound", "sound-level", "sound-volume",
        "sound-cue-scan-start", "sound-cue-match"}


def verify(options):
    provider, errors = Gtk.CssProvider(), []
    provider.connect("parsing-error", lambda _, section, exc: errors.append((section.get_start_line(), str(exc))))
    provider.load_from_data(desktop_appearance.style_data())
    for key in THEMES:
        rules = desktop_appearance.scene_rules(key)
        assert rules and f".art-{key}".encode() in rules
        provider.load_from_data(rules)
    assert not desktop_appearance.scene_rules("shield")
    assert not errors, errors
    assert desktop_appearance.selected() == "classic"
    window = open_window(options)
    for key in options.themes:
        toggle = window.options["bash_inspector"]
        toggle.set_active(not toggle.get_active())
        assert window.dirty
        verify_theme(window, key, options.contrast)
        window.destroy()
        window = open_window(options)
        assert window.appearance.key == key and window.appearance.tiles[key].get_active()
        assert not window.appearance.backdrop.get_active()
        assert not window.appearance.chrome.get_style_context().has_class("wallpaper")
        assert window.dirty == 0
        print(key, "switch, focus, draft, 4 status states, reopen OK", flush=True)
    window.options["bash_inspector"].set_active(not window.options["bash_inspector"].get_active())
    verify_keys(window)
    verify_art(window)
    if tuple(options.size) == (980, 680) and options.scale == 1:
        verify_reflow(window)
        verify_combinations(window)
    verify_sound(window)
    window.destroy()
    window = open_window(options)
    window.open_sounds()
    settle(.08)
    sound = window.appearance.sounds
    assert window.appearance.key == "xp" and window.appearance.scene == "xp"
    assert not window.appearance.backdrop.get_active()
    assert (sound.bank.get_active_id(), sound.level.get_active_id(), sound.volume.get_active_id()) == (
        "daybreak", "silent", "50")
    sound.cue.set_active_id("match")
    assert sound.override.get_active_id() == "flash"
    sound.cue.set_active_id("scan-start")
    assert sound.override.get_active_id() == "off"
    window.destroy()
    # Reopen an existing profile with both the old chrome key and a pinned picture.
    desktop_appearance.THEME_PATH.write_text("y2k")
    desktop_appearance.ART_PATH.write_text("y2k")
    window = open_window(options)
    app = window.appearance
    assert app.key == app.scene == "y2k" and app.tiles["y2k"].get_active()
    assert app.tiles["y2k"].get_accessible().get_name() == "Neon"
    assert app.artwork.get_active_id() == "y2k" and app.photo_rules
    assert voices.selected() == "daybreak" and voices.selected_level() == "silent"
    app.backdrop.set_active(True)
    window.destroy()
    window = open_window(options)
    assert window.appearance.backdrop.get_active()
    assert window.appearance.chrome.get_style_context().has_class("wallpaper")
    desktop_appearance.BACKDROP_PATH.write_bytes(b"unknown")
    window.appearance.sync_art()
    assert not window.appearance.backdrop.get_active()
    assert not window.appearance.chrome.get_style_context().has_class("wallpaper")
    window.destroy()
    desktop_appearance.THEME_PATH.write_text("../untrusted")
    assert desktop_appearance.selected() == "classic"
    print("art, audio, persistence, failure recovery OK", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--capture", type=Path)
    mode.add_argument("--profile", action="store_true", help="sample RSS over six gallery passes")
    parser.add_argument("--size", type=int, nargs=2, default=(980, 680))
    parser.add_argument("--scale", type=float, default=1.)
    parser.add_argument("--contrast", action="store_true", help="measure rendered label backgrounds using Pycairo")
    parser.add_argument("--themes", choices=tuple(THEMES), nargs="+", default=tuple(THEMES))
    parser.add_argument("--pages", nargs="+", default=("themes", "sounds", "active", "critical"))
    options = parser.parse_args()
    settings = Gtk.Settings.get_default()
    settings.set_property("gtk-xft-dpi", round(96 * options.scale * 1024))
    settings.set_property("gtk-enable-animations", False)
    with ExitStack() as stack:
        for obj, name, value in (
            (desktop.Window, "refresh", True), (desktop.Window, "sync_inspector", None),
            (desktop.offline_ui.Offline, "refresh", None), (desktop.events, "Log", Mock()),
            (desktop.preferences, "read", desktop.preferences.DEFAULTS.copy()), (voices, "play", None),
        ):
            stack.enter_context(patch.object(obj, name, return_value=value))
        if options.capture:
            capture(options)
        elif options.profile:
            profile(options)
        else:
            verify(options)


if __name__ == "__main__":
    failed = []
    def record(error_type, value, traceback):
        sys.__excepthook__(error_type, value, traceback)
        failed.append(str(value))
    sys.excepthook = record
    try:
        main()
    finally:
        HOME.cleanup()
    if failed:
        raise SystemExit("Unhandled GTK callback failure")
