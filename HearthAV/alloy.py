# SPDX-License-Identifier: GPL-2.0-only
"""Alloy Hearth shared chrome for GTK 3 and the unprivileged installer."""
from pathlib import Path
import re

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import GdkPixbuf, Gtk, Pango

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT if ROOT == Path("/usr/lib/hearthav") else ROOT/"system"
ICON = (Path("/usr/share/icons/hicolor/scalable/apps/hearthav.svg")
        if ASSETS == ROOT else ASSETS/"hearthav.svg")

STYLE = """
#hearth, #setup {
 background-color: #e6cebf;
 background-image: url("TILE"), linear-gradient(110deg,#b99d9b,#ffe4c9 38%,#f8dcc8 72%,#ad9497);
 color: #2c2632;
}
#hearth label, #setup label { color:#302b37; font-family: Cantarell, Sans; }
#hearth .paper { background:rgba(255,249,242,.93); border:1px solid #463a41; }
#hearth .muted, #setup .sub { color:#645965; font-size:10pt; }
#hearth .heading { font-size:18pt; font-weight:800; }
#hearth .smallhead { font-size:11pt; font-weight:bold; }
#hearth .panel, #hearth .side, #hearth .hero, #hearth .review, #setup .card {
 background:#fffaf4; border:1px solid #453942; border-radius: 0 0 7px 0;
 box-shadow:inset 0 1px white, 0 2px 2px alpha(#473340,.2);
}
#hearth .hero { border-bottom: 3px solid #746570; }
#hearth .hero.warning, #hearth .review {background:#fff0de; border-color:#963225; }
#hearth .hero.warning .heading, #hearth .badge {color:#9a291a;}
#hearth .number { font-size:17pt; font-weight:800; color:#372d41; }
#hearth .side .section, #hearth .caption, #setup .caption {
 font: bold 9pt Monospace; color:white; background:#393541;
 padding:6px 11px; letter-spacing:1px; border-bottom:1px solid #28222a;
}
#hearth button, #setup button, #hearth combobox button {
 background-image:linear-gradient(to bottom,#fff,#faf5ef 42%,#e6dfdd 65%,#f9f5ee);
 background-color:#f3efec; border:1px solid #897f80; border-bottom-color:#595059;
 border-radius:4px; padding:6px 11px; color:#332c39;
 box-shadow:inset 0 1px white, inset 0 -2px #c5bcbb; text-shadow:none;
}
#hearth button:hover, #setup button:hover {
 background-image:linear-gradient(#fff,#ffe0c6);border-color:#8d4835;
}
#hearth button.primary, #setup button.primary {
 background-image:linear-gradient(#d66b56,#b43928 40%,#922218 60%,#ad3426);
 border-color:#6a211b; color:white; font-weight:bold; box-shadow: inset 0 1px #ffbba1, inset 0 -2px #762015;
}
#hearth button.primary:hover, #setup button.primary:hover {
 background-image:linear-gradient(#ea7258,#bd3421 45%,#982216);
}
#hearth button.primary label, #setup button.primary label { color:white; }
#hearth button:disabled, #setup button:disabled { opacity:.62; }
#hearth .side button {background:none; border:1px solid transparent; padding:8px 9px; box-shadow:none;}
#hearth .side button:hover { background:#f4e4d7; }
#hearth .side button.current { background:#e2d9d5; border-left:3px solid #9d2f22; }
#hearth .side button.current label { font-weight:bold; }
#hearth .side .muted {font-size:9pt; padding:4px 10px;}
#hearth .scan { padding:9px 13px; }
#hearth .scan image {color:#592e2e;}
#hearth .scan.primary image {color:white;}
#hearth .chrome, #setup .brand, #hearth headerbar {
 background-image:linear-gradient(to bottom,#fff,#f5f1ed 50%,#cdc7c7);
 color:#373340; border-bottom:1px solid #524c56; text-shadow:none; box-shadow:none;
}
#hearth .brand, #setup .brand label { font: 900 16pt Sans; letter-spacing:1px; color:#35313d; }
#hearth .edition, #setup .brand label.version { font: 9pt Monospace; letter-spacing:1px; }
#hearth .rail, #setup .rail { background:#37333e; padding:0 15px; }
#hearth .rail label, #setup .rail label { color:#847b87; font: bold 9pt Monospace; }
#hearth .rail label.hot, #setup .rail label.hot {color:#ff9a58;}
#hearth .footer { background:#373440; padding:7px 14px; }
#hearth .footer label {color:#fffaf5;}
#hearth .footer button label {color:#342e39;}
#hearth treeview, #hearth textview text { background-color:#fffcf8; color:#2f2834; }
#hearth treeview:selected {background:#ffdfc7; color:#372938;}
#hearth treeview header button {background:#e8e3e0; border-radius:0;}
#hearth switch { background:#aaa0a3; border-color:#72656c; }
#hearth switch slider { background:white; }
#hearth switch:checked {background:#a63222;}
#hearth button:focus, #hearth treeview:focus, #hearth switch:focus, #setup button:focus {
 outline:2px solid #a8542b; outline-offset:-3px;
}
#hearth button.primary:focus, #setup button.primary:focus {outline-color:#ffe5a9;}
#setup .brand {padding:9px 20px;}
#setup .paper {background:#fffaf4;border:1px solid #4c4349;}
#setup .title {font-size:17pt; font-weight:800;}
#setup .hint {background:#f5eadd; padding:8px 11px; border-left:3px solid #a62e20;}
#setup .card {padding:10px;}
#setup .selected {background:#ffeedf; border-color:#aa3021;}
#setup .card label {font-weight:bold;}
#setup .card label.sub {font-weight:normal;}
#setup .buttons {background:#e6deda; border-top:1px solid #987f7d;}
#setup button.remove label {color:#9e2416;}
#setup progressbar progress, #hearth progressbar progress {background:#af3321;}
""".replace("TILE", (ASSETS/"alloy.svg").as_uri()).encode()


def style(widget, name):
    widget.get_style_context().add_class(name)
    return widget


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


def rail():
    strip = style(Gtk.Box(), "rail")
    for text in ("::::::::::::::", "/////", "/////", "/////", "/////"):
        strip.pack_start(Gtk.Label(label=text, xalign=0), True, True, 0)
    strip.pack_end(style(Gtk.Label(label="/////////"), "hot"), False, False, 0)
    return strip


def shield(size):
    """Metal shield and two fine orbital rings. Same mark as the application icon."""
    src = ICON.read_text()
    inner = src[src.index(">")+1:src.index("</svg>")]
    data = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 230 180">
    <g fill="none" transform="rotate(-26,115,90)">
    <ellipse cx="115" cy="90" rx="118" ry="30" stroke="#583748"/>
    <ellipse cx="115" cy="90" rx="116" ry="26" stroke="#a16b5a"/>
    <ellipse cx="115" cy="90" rx="120" ry="34" stroke="white"/>
    </g><g transform="translate(51 18)">{inner}</g>
    <path d="M41 28q0 13-10 13 10 0 10 13 0-13 10-13-10 0-10-13M196 84l3 9 7 3-7 2-3 8-2-8-7-2 7-3z" fill="white"/>
    </svg>"""
    loader = GdkPixbuf.PixbufLoader.new_with_type("svg")
    loader.set_size(size, int(size * 180 / 230))
    loader.write(data.encode())
    loader.close()
    return Gtk.Image.new_from_pixbuf(loader.get_pixbuf())
