# SPDX-License-Identifier: GPL-2.0-only
"""Shared chrome for GTK 3 and the unprivileged installer."""
from pathlib import Path
from string import Template
import re
import threading
import time

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, GLib, Gtk, Pango

import voices

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE
ASSETS = ROOT if ROOT == Path("/usr/lib/hearthav") else ROOT/"system"
ICON = (Path("/usr/share/icons/hicolor/scalable/apps/hearthav.svg")
        if ASSETS == ROOT else ASSETS/"hearthav.svg")

EDITION = "Ar Lorg Dóchais"

# GTK 3 has no clip-path. Four edge strokes and two overlapping fills leave
# the ten-pixel corner cuts transparent, including at fractional text scales.
PANEL = """
 background-image:
  linear-gradient(to right,transparent 9px,#302738 9px),
  linear-gradient(to left,transparent 9px,#302738 9px),
  linear-gradient(to bottom,transparent 9px,#302738 9px),
  linear-gradient(to top,transparent 9px,#302738 9px),
  linear-gradient(135deg,transparent 7px,#302738 7px,#302738 8.5px,#fffaf4 8.5px),
  linear-gradient(-45deg,transparent 7px,#302738 7px,#302738 8.5px,#fffaf4 8.5px);
"""
STYLE = Template("""
@define-color hearth_slate #3b3545;
@define-color hearth_copper #a84814;
@define-color hearth_sage #245839;
@define-color hearth_verified #edf6eb;
@define-color hearth_ochre #86420d;
@define-color hearth_attention #fff2d9;
@define-color hearth_crimson #9e281a;
@define-color hearth_hazard #ffe6d3;
#hearth, #setup, #hearth .drawer {
 background-color:#e6cebf;
 background-image:url("$tile"), radial-gradient(ellipse at 45% 50%,#fff8df 5%,#fae0c7 48%,#baa29e 86%,#897885);
 color:#2f2b37;
}
#hearth label, #setup label {
 color:#2f2b37; font:10.5pt Arial, "Liberation Sans", Sans; text-shadow:none;
}
#hearth.dialog {background:#fffaf4; border:1px solid #302738;}
#hearth.dialog headerbar {background:#383541; color:white; box-shadow:none; min-height:32px;}
#hearth.dialog headerbar .title {color:white; font-weight:bold;}
#hearth.dialog .dialog-action-area {padding:10px; background:#dfdad6;}
#hearth .muted, #setup .sub { color:#665962; font-size:10pt; }
#hearth .heading, #setup .title { font-size:18pt; font-weight:bold; letter-spacing:-.6px; }
#hearth .smallhead { font-size:11pt; font-weight:bold; }
#hearth .panel, #hearth .side, #hearth .hero, #hearth .review, #hearth .paper, #setup .paper {
 border:1px solid transparent;
 $panel
 background-size:100% 1px,100% 1px,1px 100%,1px 100%,52% 100%,52% 100%;
 background-origin:border-box; background-repeat:no-repeat;
 background-position:left top,right bottom,left top,right bottom,left top,right bottom;
 box-shadow:0 2px 2px rgba(56,43,60,.2);
}
#hearth .paper stack, #hearth .paper viewport, #setup .paper viewport {
 background-color:#fffaf4;
}
#setup .paper > scrolledwindow {
 margin:0 1px 10px 1px;
}
#hearth .hero.calm { $calm }
#hearth .hero.caution, #hearth .review.caution { $warning }
#hearth .hero.critical, #hearth .review.critical { $critical }
#hearth .hero.caution .heading, #hearth label.caution {color:@hearth_ochre;}
#hearth .hero.critical .heading, #hearth label.danger {color:#92251c;}
#hearth .badge {color:@hearth_slate; font-weight:bold;}
#hearth label.badge.caution {color:@hearth_ochre;}
#hearth label.badge.safe {color:@hearth_sage;}
#hearth .tag {
 font:bold 9pt "Liberation Mono", Monospace; color:#514858;
 background:#f0ecea; border:1px solid #9d94a0; border-radius:4px; padding:3px 7px;
}
#hearth .tag.safe {color:@hearth_sage; background:@hearth_verified; border-color:#306748;}
#hearth .tag.caution, #hearth .pending {
 color:@hearth_ochre; background:@hearth_attention; border-color:#af6317;
}
#hearth .tag.danger {color:#92251c; background:@hearth_hazard; border-color:@hearth_crimson;}
#hearth .pending {border-left:4px solid #af6317; padding:7px 10px;}
#hearth .pending .smallhead {color:@hearth_ochre;}
#hearth label.mono {font:10pt "Liberation Mono", Monospace;}
#hearth .number {font-size:17pt; font-weight:800; color:#372d41;}
#hearth .caption, #setup .caption {
 background-image:linear-gradient(45deg,transparent 4px,#fffaf4 4px),
  linear-gradient(135deg,transparent 7px,#383541 7px);
 background-size:54% 5px, 100% 100%; background-position:right top, center;
 background-repeat:no-repeat; min-height:25px; padding:5px 12px 0;
}
#hearth .caption label, #setup .caption label {
 color:white; font:8.5pt "Liberation Mono", Monospace; letter-spacing:1.3px;
}
#hearth .caption .slash, #setup .caption .slash {color:#ffad70; font-weight:bold;}
#hearth button, #setup button {
 background-image:linear-gradient(#fff,#fdfaf7 17%,#eee8e5 53%,#e3ddda 63%,#f5f2ee);
 background-color:#f3efec; border:1px solid #7a7375; min-height:24px;
 border-radius:4px; padding:5px 12px; color:#2f2b37; transition:none;
 box-shadow:inset 1px 1px white, inset 0 -2px #aaa2a0, 0 1px 1px rgba(51,40,56,.09);
 text-shadow:none; -gtk-icon-shadow:none;
}
#hearth button label, #setup button label, #hearth combobox button, #setup combobox button {
 font-size:10pt; font-weight:bold; color:#2f2b37;
}
#hearth button:hover, #setup button:hover {
 background-image:linear-gradient(#fff,#fff8f0 50%,#f6dac5); border-color:#5e3633;
}
#hearth button.primary, #setup button.primary {
 background:linear-gradient(#5b5267,@hearth_slate 43%,#322e3d 57%,@hearth_slate);
 border-color:#26222d; color:white;
 box-shadow:inset 0 1px #94899e, inset 0 -2px #211e29, 0 1px 1px rgba(51,40,56,.19);
}
#hearth button.primary:hover, #setup button.primary:hover {
 background:linear-gradient(#685d78,#4a4257 43%,#3b3545 57%,#4a4257);
}
#hearth button.safe {
 background:linear-gradient(#39704e,@hearth_sage 43%,#1e4c30 57%,@hearth_sage);
 border-color:#183a26; box-shadow:inset 0 1px #74a489, inset 0 -2px #12321f;
}
#hearth button.safe:hover {background:linear-gradient(#407956,#306748 43%,#245839 57%,#306748);}
#hearth button.danger, #setup button.danger {
 background:linear-gradient(#b33a2a,@hearth_crimson 43%,#922419 57%,@hearth_crimson);
 border-color:#691b14; box-shadow:inset 0 1px #e78c7c, inset 0 -2px #631d12;
}
#hearth button.danger:hover, #setup button.danger:hover {background:#ad3527;}
#hearth button.primary label, #setup button.primary label,
#hearth button.safe label, #hearth button.danger label, #setup button.danger label {
 color:white; text-shadow:0 1px rgba(0,0,0,.33);
}
#hearth button.caution label {color:@hearth_ochre;}
#hearth button:checked, #setup button:checked {
 background:#f9e8d9; box-shadow:inset 0 -3px @hearth_copper; border-color:@hearth_copper;
}
#hearth button:disabled, #setup button:disabled {
 background:#e8e3df; border:1px solid #b4aaac; box-shadow:inset 1px 1px 3px rgba(51,40,56,.1);
}
#hearth button:disabled label, #setup button:disabled label, #hearth button:disabled image {
 color:#665e67; text-shadow:none;
}
#hearth .side button {
 background:none; border:1px solid transparent; border-bottom-color:#dfd9d6;
 border-radius:0; padding:8px 9px; box-shadow:none; color:#524856;
}
#hearth .side button label {font-size:10.5pt;}
#hearth .side .caption {margin-bottom:5px;}
#hearth .side button:hover {background:#ece6e3;}
#hearth .side button.current {
 background:linear-gradient(#5b5260,#393541 54%,#433d48); color:#ff9858;
 border:1px solid #28252c; box-shadow:inset 0 1px #7a6f81; border-radius:3px;
}
#hearth .side button.current label {color:white;}
#hearth .side button .tag {padding:1px 5px; font-size:9pt;}
#hearth .side button .tag.caution {color:@hearth_ochre;}
#hearth .side button .tag.danger {color:#92251c;}
#hearth .side .muted {font-size:9pt; padding:5px 10px;}
#hearth .hero.calm image.state {color:@hearth_slate;}
#hearth .hero.caution image.state {color:@hearth_ochre;}
#hearth .hero.critical image.state {color:@hearth_crimson;}
#hearth button.posture {
 background:linear-gradient(#fffaf4,#f7f1ec); border-color:#736975;
 padding:6px 4px; box-shadow:inset 0 -2px #cebfb7, 0 1px 2px rgba(56,43,60,.18);
}
#hearth button.posture:hover {background:#fffdf9; border-color:#383541;}
#hearth button.posture label {color:#625764; font-size:9.5pt; font-weight:normal;}
#hearth button.posture .value {color:@hearth_slate; font-size:10pt; font-weight:bold;}
#hearth button.posture .value.safe {color:@hearth_sage;}
#hearth button.posture .value.caution {color:@hearth_ochre;}
#hearth button.posture .value.danger {color:#92251c;}
#hearth button.posture label {text-shadow:none;}
#hearth button.posture:focus {outline-color:#1391c9;}
#hearth button.posture:active:not(:disabled) {padding-top:7px; padding-bottom:5px;}
#hearth .checklist .number {font: bold 12pt "Liberation Mono", Monospace; color:#92251c;}
#hearth .field {font-weight:bold; color:#514858; font-size:10pt;}
#hearth .eyebrow {font:bold 9pt "Liberation Mono", Monospace; color:#625764; letter-spacing:.6px;}
#hearth .link {border:0; box-shadow:none; background:none; min-height:16px; padding:3px 6px;}
#hearth .link label {color:#444162; text-decoration:underline;}
#hearth .link:active:not(:disabled) {padding-top:4px; padding-bottom:2px;}
#hearth paned > separator {min-height:7px; background:#d9ceca;}
#hearth .scan {padding:9px 12px;}
#hearth .scan image {color:@hearth_copper;}
#hearth .scan.primary image {color:#ffad70;}
#hearth button:active:not(:disabled), #setup button:active:not(:disabled) {
 padding-top:6px; padding-bottom:4px; box-shadow:inset 0 1px 3px rgba(51,40,56,.4);
}
#hearth .side button:active {padding-top:9px; padding-bottom:7px;}
#hearth button.scan:active {padding-top:10px; padding-bottom:8px;}
#hearth .chrome, #setup .chrome {
 background-image:linear-gradient(#fff 2%,#f5f2ef 45%,#e1ddda 82%,#cac6c7);
 padding:6px 20px; min-height:55px; box-shadow:inset 0 -1px white;
}
#hearth .brand, #setup .brand {
 font:900 18.75pt "Arial Black", "DejaVu Sans", Sans; letter-spacing:.6px; color:#383441;
}
#hearth .edition, #setup .edition {
 font:8.5pt "Liberation Mono", Monospace; letter-spacing:1px; color:#544a54;
}
#hearth .edition.badge {font-weight:bold; color:@hearth_slate;}
#hearth .signature, #setup .signature {
 font:8pt "Liberation Mono", Monospace; letter-spacing:2.2px; color:#383441;
}
#hearth .product, #setup .product {
 font-size:15pt; font-weight:bold; letter-spacing:-.6px;
 border-left:1px solid #afa9a9; padding:4px 0 4px 19px;
}
#hearth .rail, #setup .rail {
 background:linear-gradient(#453f4b,#302e39); padding:0 20px; min-height:18px;
 border-top:1px solid #1d1822; border-bottom:1px solid #2d2731;
}
#hearth .bezel, #setup .bezel {
 padding:5px; border:1px solid #2c232d; border-radius:6px;
 background:linear-gradient(155deg,#635762,#e3dddd 21%,#514752 59%,#ac9e9f);
 box-shadow:0 1px white;
}
#hearth .screen, #setup .screen {
 border-radius:3px; border:1px solid #0e0913; color:#fff0df;
 background-image:linear-gradient(173deg,rgba(255,255,255,.06) 19%,transparent 19.4%),
  repeating-linear-gradient(0deg,rgba(239,202,179,.05),rgba(239,202,179,.05) 1px,transparent 1px,transparent 18px),
  repeating-linear-gradient(90deg,rgba(239,202,179,.05),rgba(239,202,179,.05) 1px,transparent 1px,transparent 18px),
  radial-gradient(ellipse 35% 90% at 19% 50%,#9a4634,#5a3031 43%,transparent),
  linear-gradient(120deg,#251e29,#17161e 60%,#28232b);
 box-shadow:inset 0 0 14px #0e060e;
}
#hearth .screen label, #setup .screen label {color:#fff0df;}
#hearth .screen .measure, #setup .screen .measure {
 color:#f2e6de; font:8.5pt "Liberation Mono", Monospace; letter-spacing:.5px;
}
#hearth .screen .glow, #setup .screen .glow {color:#ff9858;}
#hearth .screen .rose {color:#ffacaa;}
#hearth .footer {background:#383541; padding:6px 20px; min-height:28px; border-top:1px solid #27232f;}
#hearth .footer label {color:#f4e5df; font-size:9.5pt;}
#hearth .footer button label {color:#2f2b37;}
#hearth .footer button:disabled label {color:#665e67;}
#hearth .footer spinner {color:#ff9858;}
#hearth .footer .lamp {font-size:13pt;}
#hearth .screen .signal {font-weight:bold;}
#hearth .footer .idle {color:#9d94a0;}
#hearth .screen .idle {color:#d8d1d9;}
#hearth .footer .active, #hearth .screen .active {color:#5bd18a;}
#hearth .footer .attention, #hearth .screen .attention {color:#ffad52;}
#hearth .footer .critical, #hearth .screen .critical {color:#ff8078;}
#hearth treeview, #hearth textview text, #hearth entry, #setup entry {
 background-color:#fffcf8; color:#2f2b37;
}
#hearth treeview:hover {background:#ece6e3;}
#hearth treeview:selected {
 background:#e4dfeb; color:#2f2b37;
}
#hearth treeview header button {
 background:#ded8d6; border-radius:0; border-color:white #bcb1b0 #bcb1b0 transparent;
 box-shadow:none; min-height:18px;
}
#hearth treeview header button label {
 font:bold 9pt "Liberation Mono", Monospace; color:#544a54; letter-spacing:1px;
}
#hearth switch {background:#aaa0a3; border-color:#72656c;}
#hearth switch slider {background:white; border-color:#72656c;}
#hearth switch:checked, #hearth check:checked, #setup check:checked, #setup radio:checked {
 background:@hearth_slate; border-color:#28252c; color:white; -gtk-icon-shadow:none;
}
#hearth switch:disabled {background:#d3ccca; border-color:#978f92;}
#hearth button:focus, #hearth treeview:focus, #hearth switch:focus, #setup button:focus,
#hearth checkbutton:focus, #setup checkbutton:focus, #setup radiobutton:focus,
#hearth entry:focus, #hearth textview:focus, #hearth expander:focus, #hearth combobox:focus {
 outline:3px solid #1391c9; outline-offset:-3px;
}
#hearth button.primary:focus, #setup button.primary:focus, #hearth .side button.current:focus,
#hearth button.safe:focus, #hearth button.danger:focus, #setup button.danger:focus {
 outline-color:#fff6d9;
}
#setup .hint {background:#f5eadd; padding:8px 11px; border-left:3px solid @hearth_copper;}
#setup .support {
 background:#f5eadd; border:1px solid #c9b5a6; border-left:4px solid @hearth_copper;
 border-radius:4px; padding:10px 12px;
}
#setup .support label.eyebrow {color:@hearth_copper;}
#setup .support label:link, #setup label:link {color:@hearth_copper;}
#setup .support label:visited, #setup label:visited {color:#514858;}
#setup .medallion {
 background:radial-gradient(ellipse at 45% 35%,#645366,#292530 70%);
 padding:10px; border-radius:50%; border:2px solid #655a68;
 box-shadow:inset 0 1px 4px #14121b, 0 1px 0 white;
}
#setup .card, #hearth .card {padding:10px; border:1px solid #302738; border-radius:4px; background:#fffaf4;}
#setup .card:hover, #hearth .card:hover {background:#ece6e3;}
#setup .card.selected, #hearth .card.selected {background:#f8ecdf; border-color:@hearth_copper; box-shadow:inset 4px 0 @hearth_copper;}
#setup .card label, #hearth .card label {font-weight:bold;}
#setup .card label.sub, #hearth .card label.muted {font-weight:normal;}
#setup .buttons {background:#dfdad6; border-top:1px solid #987f7d; padding:12px 16px;}
#setup button.remove label {color:@hearth_crimson;}
#setup .logbox {border:1px solid #302738; border-radius:4px; background:#18151f;}
#setup textview.logview, #setup textview.logview text {
 background-color:#18151f; color:#f4e8dc; font:9.5pt "Liberation Mono", "DejaVu Sans Mono", Monospace;
}
#setup .eyebrow {font:bold 9pt "Liberation Mono", Monospace; color:#625764; letter-spacing:.6px;}
#setup progressbar trough, #hearth progressbar trough {
 background:#e6dfd9; border:1px solid #968c94; border-radius:4px; min-height:18px;
}
#setup progressbar progress, #hearth progressbar progress {
 background:linear-gradient(#c65e23,@hearth_copper 50%,#8e3a0f);
 border:1px solid #763411; border-radius:3px; min-height:16px;
}
#setup progressbar text, #hearth progressbar text {
 color:#2f2b37; font:bold 9pt "Liberation Mono", Monospace;
}
#hearth .footer progressbar trough {
 background:#25212d; border-color:#5a5265; min-height:14px;
}
#hearth .footer progressbar text {
 color:#fff5eb; font:bold 8.5pt "Liberation Mono", Monospace;
}
""").substitute(
    panel=PANEL,
    calm=PANEL.replace("#302738", "#655871"),
    warning=PANEL.replace("#302738", "#af6317").replace("#fffaf4", "#fff2d9"),
    critical=PANEL.replace("#302738", "#9e281a").replace("#fffaf4", "#ffe6d3"),
    tile=(ASSETS/"alloy.svg").as_uri(),
).encode()


def style(widget, name):
    widget.get_style_context().add_class(name)
    return widget


def tone(widget, name):
    """Change the semantic treatment without disturbing layout or focus classes."""
    context = widget.get_style_context()
    for role in ("safe", "caution", "danger", "primary"):
        if role != name:
            context.remove_class(role)
    if name:
        context.add_class(name)


def report_tone(heading, report):
    """Use the same visual priority for Rescue and the returned offline report."""
    style(heading, "badge")
    incomplete = (report["status"] != "complete" or not report.get("submitted")
                  or report.get("gaps") or report.get("reviews"))
    tone(heading, "danger" if report.get("matches") else "caution" if incomplete else "safe")


def keep_name(label):
    """Keep HearthAV intact without adding invisible characters to copied text."""
    def update(widget, *_):
        attrs = Pango.AttrList()
        # Pango offsets are UTF-8 bytes. Match the wordmark and mixed case alike.
        for match in re.finditer(b"hearthav", widget.get_text().encode("utf-8"), re.I):
            for attr in (Pango.attr_allow_breaks_new(False), Pango.attr_insert_hyphens_new(False)):
                attr.start_index, attr.end_index = match.span()
                attrs.insert(attr)
        widget.set_attributes(attrs)
    update(label)
    label.connect("notify::label", update)
    return label


def motion_enabled(widget):
    return widget.get_settings().get_property("gtk-enable-animations")


def activity(widget, active):
    """Drive a spinner or indeterminate bar only while visible, busy and allowed to move."""
    def refresh(item, *_):
        animate = item._busy and item.get_mapped() and motion_enabled(item)
        if isinstance(item, Gtk.Spinner):
            item.set_property("active", animate)
        elif animate and not item._pulse_id:
            def pulse():
                item.pulse()
                return GLib.SOURCE_CONTINUE

            item.pulse()
            item._pulse_id = GLib.timeout_add(100, pulse)
        elif not animate and item._pulse_id:
            GLib.source_remove(item._pulse_id)
            item._pulse_id = 0
            item.set_fraction(0)

    def mapped(item):
        item._settings_id = item.get_settings().connect(
            "notify::gtk-enable-animations", lambda *_: refresh(item))
        refresh(item)

    def unmapped(item):
        item.get_settings().disconnect(item._settings_id)
        refresh(item)

    if widget.get_no_show_all():
        widget.set_visible(active)
    widget._busy = active
    if not hasattr(widget, "_pulse_id"):
        widget._pulse_id = 0
        widget.connect("map", mapped)
        widget.connect("unmap", unmapped)
        if widget.get_mapped():
            mapped(widget)
            return
    refresh(widget)


def _svg_image(pixbuf, fallback_icon=None):
    if pixbuf is not None:
        return Gtk.Image.new_from_pixbuf(pixbuf)
    if fallback_icon:
        return Gtk.Image.new_from_icon_name(fallback_icon, Gtk.IconSize.DIALOG)
    return Gtk.Image()


def header(title, extra=None):
    chrome = style(Gtk.Box(spacing=11), "chrome")
    try:
        mark = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(ICON), 41, 48, True)
    except (GLib.Error, OSError):
        mark = None
    chrome.add(_svg_image(mark, "security-high"))
    brand = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2, valign=Gtk.Align.CENTER)
    brand.add(style(Gtk.Label(label="HEARTHAV", xalign=0), "brand"))
    brand.add(style(Gtk.Label(label=EDITION, xalign=0), "signature"))
    chrome.add(brand)
    chrome.add(style(Gtk.Label(label=title, valign=Gtk.Align.CENTER), "product"))
    if extra:
        chrome.pack_end(extra, False, False, 0)
    return chrome


def svg_pixbuf(body, width, height, view=None):
    """Use the same SVG loader as the app icon, including on GTK builds without pycairo."""
    view = view or f"{width} {height}"
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {view}">{body}</svg>'
    loader = None
    try:
        loader = GdkPixbuf.PixbufLoader.new_with_type("svg")
        loader.set_size(width, height)
        loader.write(svg.encode())
        loader.close()
        return loader.get_pixbuf()
    except GLib.Error:
        if loader is not None:
            try:
                loader.close()
            except GLib.Error:
                pass
        return None


def dots(width):
    pattern = """<defs><pattern id="dots" width="4" height="4" patternUnits="userSpaceOnUse">
    <circle cx="2" cy="2" r="1" fill="#a7a0a7"/></pattern></defs>
    <rect width="100%" height="100%" fill="url(#dots)"/>"""
    return _svg_image(svg_pixbuf(pattern, width, 8))


def caption(title):
    bar = style(Gtk.Box(spacing=8), "caption")
    bar.add(style(Gtk.Label(label="/"), "slash"))
    bar.add(Gtk.Label(label=title, xalign=0))
    bar.pack_end(dots(52), False, False, 0)
    return bar


def rail():
    strip = style(Gtk.Box(), "rail")
    strip.add(dots(88))
    for _ in range(6):
        count, color = 5, "#77727e"
        path = "".join(f"M{7*i+5} 0h4l-5 8H{7*i}Z" for i in range(count))
        marks = svg_pixbuf(f'<path d="{path}" fill="{color}"/>', count*7+2, 8)
        strip.pack_start(Gtk.Box(), True, True, 0)
        strip.add(_svg_image(marks))
    return strip


def shield(size):
    """The application's shield, framed by the three orbits of the kit display."""
    try:
        src = ICON.read_text()
        inner = src[src.index(">")+1:src.index("</svg>")]
    except (OSError, ValueError):
        return _svg_image(None, "security-high")
    body = f"""<defs><path id="star" d="M0-13Q1 0 9 0Q1 0 0 13Q-1 0-9 0Q-1 0 0-13Z"
        fill="#fff9d9"/></defs>
    <g transform="rotate(-26,90,76)" fill="none">
        <ellipse cx="90" cy="76" rx="96" ry="26" stroke="#ebc7ba" stroke-width="1.2"/>
        <ellipse cx="90" cy="76" rx="93" ry="22" stroke="#f89b73" stroke-width=".7"/>
        <ellipse cx="90" cy="76" rx="98" ry="31" stroke="#ffccb3" stroke-width=".7"/>
    </g>
    <g transform="translate(31 10) scale(.922)">{inner}</g>
    <g xmlns:xlink="http://www.w3.org/1999/xlink">
        <use xlink:href="#star" transform="translate(43 29)"/>
        <use xlink:href="#star" transform="translate(157 65) scale(.65)"/>
        <use xlink:href="#star" transform="translate(30 123) scale(.45)"/>
    </g>"""
    return _svg_image(svg_pixbuf(body, size, round(size*152/180), "180 152"), "security-high")


def portrait(size):
    """A desktop scene can replace this emblem. Other surfaces keep the original shield."""
    frame = style(Gtk.Box(), "portrait")
    edge = style(Gtk.Box(), "fade")
    frame.pack_start(edge, True, True, 0)
    edge.add(shield(size))
    return frame


class Scope:
    """An on-demand waveform display shared by the desktop and Rescue."""

    def __init__(self, *, artwork=False):
        self.view = style(Gtk.Box(), "bezel")
        screen = style(Gtk.Box(spacing=12), "screen")
        self.view.pack_start(screen, True, True, 0)
        screen.add(portrait(128) if artwork else shield(128))
        readout = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, border_width=10)
        screen.pack_start(readout, True, True, 0)

        def row():
            line = Gtk.Box(spacing=6)
            left, right = (style(Gtk.Label(), "measure") for _ in range(2))
            line.add(left)
            line.pack_end(right, False, False, 0)
            readout.add(line)
            return left, right

        self.status, self.clock = row()
        self.plot = Gtk.Overlay()
        self.plot.add(Gtk.Box(height_request=68))
        self.trace = Gtk.Image()
        self.plot.add_overlay(self.trace)
        self.plot.connect("size-allocate", self.resize)
        readout.pack_start(self.plot, True, True, 0)
        self.bank_name, self.peak = row()
        self.handle = self.signal = self.request = self.selection = None
        self.tick = None
        self.view.connect("unmap", lambda *_: self.stop())
        self.view.connect("destroy", self.destroy)

    def destroy(self, *_):
        self.request = None
        self.stop()

    def load(self, bank, cue, volume="100"):
        """Decode only on selection. Ignore results for choices that were replaced."""
        self.stop()
        self.status.get_style_context().remove_class("rose" if bank != "light" else "glow")
        style(self.status, "rose" if bank == "light" else "glow")
        ink = self.status.get_style_context().get_color(self.status.get_state_flags()).to_string()
        if self.signal and self.selection == (bank, cue, volume, ink):
            return
        self.selection = (bank, cue, volume, ink)
        self.request = request = object()
        self.signal = None
        self.size = None
        self.trace.clear()
        self.clock.set_text("")
        self.peak.set_text("")
        self.bank_name.set_text(voices.BANKS[bank].partition("·")[0].strip().upper())
        if bank == "off":
            self.status.set_text("■  MUTED")
            return
        self.status.set_text("■  LOADING")

        def ready(data):
            if self.request is not request:
                return
            if not data:
                self.status.set_text("■  UNAVAILABLE")
                return
            bars, self.duration, peak = data
            self.peak.set_text(f"PEAK {peak:.1f} dBFS")
            self.status.set_text("■  PLAYING" if self.handle else "■  READY")
            path = "".join(f"M{2*i} {60-h}h1.55v{2*h}h-1.55Z" for i, h in enumerate(bars))
            pixbufs = tuple(svg_pixbuf(f'<path d="{path}" fill="{color}"/>', 480, 120)
                            for color in (ink, "#fff6d9"))
            self.signal = pixbufs if all(p is not None for p in pixbufs) else None
            self.resize(self.plot, self.plot.get_allocation())

        def read():
            GLib.idle_add(ready, voices.waveform(bank, cue, volume=volume))

        threading.Thread(target=read, daemon=True).start()

    def resize(self, _, allocation):
        size = allocation.width, allocation.height
        if self.signal and size != self.size and min(size) > 0:
            self.size = size
            self.base, self.played = (p.scale_simple(*size, GdkPixbuf.InterpType.BILINEAR)
                                      for p in self.signal)
            self.draw(0)

    def draw(self, elapsed):
        self.clock.set_text(f"{elapsed:.2f} / {self.duration:.2f} s")
        if elapsed == 0:
            self.trace.set_from_pixbuf(self.base)
            return
        width, height = self.size
        x = round(width * elapsed / self.duration)
        frame = self.base.copy()
        if x:
            self.played.copy_area(0, 0, x, height, frame, 0, 0)
        if 0 < x < width:
            frame.new_subpixbuf(x, 0, 1, height).fill(0xffffffff)
        self.trace.set_from_pixbuf(frame)

    def advance(self, *_):
        if self.handle is None or not motion_enabled(self.view):
            self.tick = None
            return GLib.SOURCE_REMOVE
        if self.signal and self.size and self.handle.started is not None:
            elapsed = min(time.monotonic() - self.handle.started, self.duration)
            self.draw(elapsed)
            if elapsed == self.duration:
                self.tick = None
                return GLib.SOURCE_REMOVE
        return GLib.SOURCE_CONTINUE

    def play(self, callback):
        self.stop()

        def finished(ok):
            if handle is self.handle:
                self.stop()
                callback(ok)

        handle = voices.play(self.selection[1], preview=True, callback=lambda ok: GLib.idle_add(finished, ok))
        if not handle:
            callback(False)
            return
        self.handle = handle
        self.status.set_text("■  PLAYING")
        if motion_enabled(self.view):
            self.tick = self.view.add_tick_callback(self.advance)

    def stop(self):
        if self.handle:
            self.handle.stop()
            self.handle = None
            self.status.set_text("■  READY" if self.signal else "■  UNAVAILABLE")
            if self.signal and self.size:
                self.draw(0)
        if self.tick is not None:
            self.view.remove_tick_callback(self.tick)
            self.tick = None
