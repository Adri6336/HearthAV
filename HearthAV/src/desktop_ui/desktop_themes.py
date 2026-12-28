# SPDX-License-Identifier: GPL-2.0-only
"""Closed desktop theme catalogue and GTK 3 rules. No file access, policy or GTK imports."""
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class Palette:
    """Surface and control colors. Keep alert meaning separate from decorative accents."""
    paper: str
    ink: str
    muted: str
    edge: str
    hover: str
    focus: str
    primary: str
    on_primary: str
    display: str
    light: str
    dark: bool = False

    @property
    def states(self):
        # Same three pairs in every colorway of the same luminance.
        if self.dark:
            return (("#88edbd", "#15322b"), ("#ffcf75", "#402b14"), ("#ff9e99", "#451f2c"))
        return (("#205838", "#edf6eb"), ("#783b05", "#fff2d9"), ("#911931", "#ffe8ec"))


@dataclass(frozen=True)
class Theme:
    name: str
    description: str
    bank: str
    colors: Palette
    radius: int
    backdrop: str
    header: str
    titlebar: str
    rail: str
    control: str
    action: str
    shadow: str


# Classic inherits the existing alloy.STYLE. Its swatches also dress the new controls.
CLASSIC = Theme(
    "Hearth Classic", "Warm copper, cream panels and dark enamel.", "light",
    Palette("#fffaf4", "#2f2b37", "#665962", "#786c78", "#f8ecdf", "#006b96",
            "#3b3545", "#ffffff", "#211923", "#ffad70"),
    5, "", "", "", "", "", "", "",
)
AERO = Theme(
    "Frutiger Aero", "Clear blue glass, sunlit grass and water.", "dew",
    Palette("#f7fdff", "#082e48", "#365971", "#5485a2", "#dbf5ff", "#005594",
            "#005d94", "#ffffff", "#062436", "#aff477"),
    10,
    "radial-gradient(ellipse at 18% 95%, #bfe57a, transparent 45%),"
    "radial-gradient(ellipse at 85% 10%, #fff, transparent 48%),"
    "linear-gradient(160deg, #53bbec, #c5edff 53%, #64d1d1)",
    "linear-gradient(#fbffff, #d4f1ff 49%, #abdfff 50%, #ddfaff)",
    "linear-gradient(#2377a6,#086695 47%,#005787 50%,#116993)",
    "linear-gradient(#0088bf, #05689b 53%, #00a2cb)",
    "linear-gradient(#ffffff, #f0fcff 47%, #caebfa 50%, #e9faff 98%)",
    "linear-gradient(#176ea5, #116899 44%, #004d83 48%, #036893 95%)",
    "inset 0 1px white, inset 0 -1px #95b8ce, 0 1px 2px rgba(0,59,95,.20)",
)
# Keep the original y2k key for saved themes, pinned pictures and shipped filenames.
NEON = Theme(
    "Neon", "Liquid chrome, electric pink and ice blue on midnight violet.", "flash",
    Palette("#1d192f", "#fff7ff", "#d4c3e6", "#8775aa", "#3a2e54", "#6efaff",
            "#ff86cb", "#220c2c", "#110e22", "#72fbff", True),
    14,
    "radial-gradient(ellipse at 0% 5%, #3b317c, transparent 63%),"
    "radial-gradient(ellipse at 95% 85%, #611546, transparent 62%),"
    "linear-gradient(135deg,#191328,#090a1c)",
    "linear-gradient(115deg, #11122b 13%, #372459 64%, #440e3f 99%)",
    "linear-gradient(115deg, #29254f, #4e225e)",
    "linear-gradient(100deg, #52e8ff, #a88dff 48%, #ff3cb2, #ffd6ef)",
    "linear-gradient(#433954, #2c233f 49%, #231d38 50%, #3c3258)",
    "linear-gradient(112deg,#90f8fc, #edb6ff 62%, #ff8bd5)",
    "inset 0 1px rgba(255,255,255,.24), 0 2px 3px rgba(9,3,27,.5)",
)
DESKTOP = Theme(
    "Desktop 98", "Teal desktop, squared keycaps and a navy title bar.", "dial",
    Palette("#e8e7e0", "#141a22", "#384653", "#54575e", "#d5e8fa", "#002d70",
            "#103375", "#ffffff", "#0c2028", "#72f1e2"),
    0,
    "linear-gradient(#017775, #147f7b)",
    "linear-gradient(#e9e9e5, #cdcec9)",
    "linear-gradient(to right, #0e2870, #235693)",
    "linear-gradient(#838380, #f8f8f7 44%, #aaaaa7)",
    "linear-gradient(#f6f6f2, #d8d8d1)",
    "linear-gradient(#214682, #0b2a6c)",
    "inset 2px 2px white, inset -2px -2px #909491",
)
TANGERINE = Theme(
    "Tangerine", "Frosted plastic, warm ivory and anodized orange.", "jelly",
    Palette("#fffaf0", "#3c231f", "#704637", "#a4603d", "#ffe5c6", "#833309",
            "#94330b", "#ffffff", "#301913", "#ffca83"),
    12,
    "radial-gradient(ellipse at 25% 8%, #fff1bf, transparent 59%),"
    "repeating-linear-gradient(0deg,rgba(255,255,255,.13) 0px,transparent 1px,transparent 4px),"
    "linear-gradient(145deg,#f6b151,#fe8747 76%,#e54d28)",
    "repeating-linear-gradient(0deg,rgba(123,63,17,.07),transparent 1px,transparent 4px),"
    "linear-gradient(#fffdf5, #ffeacc)",
    "linear-gradient(#ab4520, #8c2f0c)",
    "linear-gradient(#f6a049,#f66d1e 55%,#d95019)",
    "linear-gradient(#fff,#fffaf1 46%,#f1d9c3 52%,#fff8e6)",
    "linear-gradient(#ac4312, #943510 49%, #822604 51%, #993207)",
    "inset 0 2px white, inset 0 -2px #e5b998, 0 1px 2px rgba(92,31,9,.17)",
)
HIFI = Theme(
    "Midnight Hi-Fi", "Graphite, machined aluminium and a mint display.", "disc",
    Palette("#1e252a", "#edf6f6", "#b8c9cc", "#727f83", "#304347", "#65ffdb",
            "#7cf2cc", "#082d2b", "#071715", "#83fddb", True),
    4,
    "repeating-linear-gradient(90deg,rgba(255,255,255,.02),transparent 1px,transparent 3px),"
    "linear-gradient(138deg,#47525a,#161d21 51%,#343e42)",
    "repeating-linear-gradient(0deg,rgba(255,255,255,.044),transparent 1px,transparent 3px),"
    "linear-gradient(#38444c, #171e22)",
    "linear-gradient(#303a40, #101517)",
    "linear-gradient(#141a1d, #444f51 50%, #090d10)",
    "linear-gradient(#3a444b,#293236 51%,#252c31)",
    "linear-gradient(#a3ffe3, #67dabd)",
    "inset 0 1px #657378, inset 0 -1px #101618, 0 1px 1px #101517",
)
_LUNA_BLUE = "linear-gradient(#1b65dc, #0054e3 14%, #0046c7 58%, #1260e0 88%, #0037a6)"
LUNA = Theme(
    "Luna XP", "Windows XP colors and rolling green hills.", "daybreak",
    Palette("#ece9d8", "#0f2042", "#344a70", "#003c74", "#dceaff", "#0a3c9e",
            "#1552b8", "#ffffff", "#0a2661", "#d1efff"),
    4,
    "linear-gradient(165deg, #7ba2e7, #6887de 46%, #506fd1)",
    _LUNA_BLUE, _LUNA_BLUE,
    "linear-gradient(to right, #003a9e, #e88424 18%, #ffbe52 50%, #e88424 82%, #003a9e)",
    "linear-gradient(#ffffff, #f8f8f4 45%, #ecebe3 82%, #d8d4c8)",
    "linear-gradient(#2f8225, #297a1f 36%, #1f6f16 58%, #2a7c20 86%, #1b6113)",
    "inset 0 1px #ffffff, inset 0 -2px #d6d0c5, inset 1px 0 #f4f3ee, inset -1px 0 #e4e1d6, 0 1px 1px rgba(0,30,84,.16)",
)
THEMES = MappingProxyType({
    "classic": CLASSIC, "aero": AERO, "y2k": NEON,
    "desk98": DESKTOP, "tangerine": TANGERINE, "hifi": HIFI, "xp": LUNA,
})
ARTWORK = MappingProxyType({
    "match": "Match theme", "classic": "Cast enamel", "aero": "Morning dew",
    "y2k": "Liquid chrome", "desk98": "Home key", "tangerine": "MiniDisc",
    "hifi": "Receiver", "xp": "Rolling hills", "shield": "Original shield",
})
BACKDROPS = frozenset({"on", "off"})


def scene_key(theme, artwork):
    """The shield uses the built-in SVG. All other keys identify one bundled photo."""
    if theme not in THEMES or artwork not in ARTWORK:
        return "shield"
    return theme if artwork == "match" else artwork


def _rules(key, groups, *, drawer=False):
    """Keep inspector rules inside its frame, even when it shares the desktop screen."""
    scope = "#hearth .skin-" + key + (".drawer" if drawer else "")
    for selectors, css in groups:
        yield ",\n".join((scope + " " + selector.strip()).rstrip() for selector in selectors.split(","))
        yield " {" + css + "}\n"


def _surfaces(key, theme):
    c = theme.colors
    r = theme.radius
    edge = f"border:1px solid {c.edge};border-radius:{r}px;"
    panel = f"background:{c.paper};{edge}box-shadow:0 2px 5px rgba(0,12,32,.18);"
    yield "", f"background:{theme.backdrop};color:{c.ink};"
    yield "label, .number, .brand, .signature, .product, .badge, .field", f"color:{c.ink};"
    yield ".muted, .eyebrow, .edition, .edition.badge", f"color:{c.muted};"
    yield ".chrome", f"background:{theme.header};box-shadow:inset 0 -1px {c.edge};"
    yield ".product", f"border-color:{c.edge};"
    yield ".rail", f"background:{theme.rail};min-height:8px;border:none;"
    yield ".rail image", "opacity:0;"
    yield ".side, .panel, .hero, .hero.calm, .review, .paper", panel
    yield ".card", f"background:{c.paper};{edge}"
    yield ".paper stack, .paper viewport", f"background:{c.paper};"
    yield ".caption", (f"background:{theme.titlebar};border-radius:{max(0, r-1)}px {max(0, r-1)}px 0 0;"
                       "min-height:29px;padding:0 12px;")
    yield ".caption label", "color:white;font-weight:bold;"
    yield ".caption .slash", f"color:{c.light};"
    yield ".caption image", "opacity:.5;"
    yield ".bezel", (f"background:linear-gradient(152deg,{c.edge},#e6e6ed 42%,{c.edge} 67%,#acabb8);"
                     f"padding:3px;border:1px solid {c.edge};border-radius:{r}px;box-shadow:none;")
    yield ".screen", (f"background:{c.display};border-radius:{max(0, r-3)}px;"
                      "box-shadow:inset 0 0 5px rgba(0,0,0,.4);")
    yield ".screen label, .screen .measure, .footer label", "color:#f6fcff;"
    yield ".screen .glow, .screen .rose, .footer spinner", f"color:{c.light};"
    yield ".footer", f"background:{c.display};border-color:{c.edge};"
    yield ".footer .idle, .screen .idle", "color:#d4dce3;"
    yield ".footer .active, .screen .active", "color:#87ecaf;"
    yield ".footer .attention, .screen .attention", "color:#ffcd84;"
    yield ".footer .critical, .screen .critical", "color:#ff9696;"
    yield ".hero.calm image.state", f"color:{c.focus};"
    yield "separator, paned > separator", f"background:{c.edge};"
    yield "scrollbar, scrollbar trough", f"background:{c.paper};border-color:{c.edge};"
    yield "scrollbar slider", f"background:{c.edge};border-color:{c.paper};"
    yield "scrollbar slider:hover", f"background:{c.focus};"
    yield "progressbar trough", f"background:{c.paper};border-color:{c.edge};"
    yield "progressbar progress", f"background:{theme.action};border-color:{c.primary};"
    yield "progressbar text", f"color:{c.ink};"
    yield ".footer progressbar text", "color:white;"
    if key == "desk98":
        yield ".side, .panel, .hero.calm, .paper", "box-shadow:inset 2px 2px white, inset -2px -2px #808080;"
        yield ".caption label", "letter-spacing:.25px;font-family:Sans;"
        yield ".side button.current", "border-radius:0;"
    elif key == "y2k":
        yield ".brand", "font-style:italic;letter-spacing:1px;text-shadow:2px 0 #c52c8a,-2px 0 #06839d;"
        yield ".signature", f"color:{c.light};"
        yield ".rail", "min-height:5px;"
    elif key == "hifi":
        yield ".brand, .caption label", f"color:{c.light};"
        yield ".signature, .smallhead", "letter-spacing:.35px;"
    elif key == "aero":
        yield ".side, .hero.calm, .panel, .paper", "box-shadow:inset 0 0 8px #99d1ed,0 3px 7px rgba(0,42,86,.22);"


def _controls(theme):
    c = theme.colors
    radius = theme.radius
    control = (f"background:{theme.control};color:{c.ink};border:1px solid {c.edge};"
               f"border-radius:{radius}px;box-shadow:{theme.shadow};")
    active = (f"background:{theme.action};color:{c.on_primary};border:1px solid {c.primary};"
              f"border-radius:{radius}px;box-shadow:inset 0 1px rgba(255,255,255,.23);")
    yield "button, button.posture, combobox button, treeview header button", control
    yield ("button label, combobox button, button.posture .value, .side button label, "
           ".footer button label, treeview header button label"), f"color:{c.ink};text-shadow:none;"
    yield "button.posture label", f"color:{c.muted};"
    yield ".scan image, .link label", f"color:{c.focus};"
    yield ".side button", (f"background:none;box-shadow:none;border-color:transparent;"
                           f"border-bottom-color:alpha({c.edge},.36);color:{c.muted};")
    yield "button:hover, button.posture:hover, .side button:hover, .card:hover", (
        f"background:{c.hover};border-color:{c.focus};")
    yield "button.primary, button:checked, .side button.current", active
    yield "button.primary:hover, .side button.current:hover", f"border-color:{c.focus};"
    yield ("button.primary label, button:checked label, .side button.current label, "
           ".scan.primary image"), f"color:{c.on_primary};text-shadow:none;"
    yield "button.safe, button.safe:hover", "background:#225938;border-color:#194128;color:white;"
    yield "button.danger, button.danger:hover", "background:#992b20;border-color:#781d15;color:white;"
    yield "button.safe label, button.danger label", "color:white;"
    yield "button:disabled, switch:disabled", f"background:{c.paper};border-color:{c.edge};box-shadow:none;"
    yield "button:disabled label, button:disabled image, .scan.primary:disabled image", (
        f"color:{c.muted};text-shadow:none;")
    yield "switch", f"background:{c.hover};border-color:{c.edge};"
    yield "switch slider", f"background:{c.paper};border-color:{c.edge};"
    yield "switch:checked, check:checked, radio:checked", (
        f"background:{c.primary};color:{c.on_primary};border-color:{c.primary};")
    yield "entry, treeview, textview, textview text, list, row", f"background:{c.paper};color:{c.ink};"
    yield "entry image, entry placeholder", f"color:{c.muted};"
    yield "treeview:hover, row:hover", f"background:{c.hover};"
    yield "treeview:selected, row:selected, entry selection, textview text selection", (
        f"background:{c.primary};color:{c.on_primary};")
    yield ".card.selected", f"background:{c.hover};border-color:{c.focus};box-shadow:inset 4px 0 {c.focus};"
    yield ("button:focus, button.posture:focus, treeview:focus, switch:focus, entry:focus, "
           "checkbutton:focus, radiobutton:focus, textview:focus, expander:focus, combobox:focus"), (
        f"outline:3px solid {c.focus};outline-offset:-3px;")
    yield "button.primary:focus, button:checked:focus, .side button.current:focus", f"outline-color:{c.on_primary};"
    yield "button.safe:focus, button.danger:focus", "outline-color:white;"


def _luna():
    """Glossy title bars, blue task panes, beveled controls and warm amber accents of Windows XP Luna."""
    yield "", 'font-family:Tahoma, "Liberation Sans", Sans;'
    yield ".chrome, .caption", (
        "box-shadow:inset 0 1px #8bc6ff,inset 0 3px #3d95ff,inset 0 7px 6px #1f74f2,inset 0 -2px #002e96;")
    yield ".chrome label, .chrome .edition, .caption label", (
        "color:white;text-shadow:1px 1px #002078;letter-spacing:0;")
    yield ".chrome .product", "border-color:#8cb6fb;"
    yield ".chrome .brand", 'font-family:"Trebuchet MS","Liberation Sans",Sans;font-style:italic;'
    yield ".rail", "min-height:3px;box-shadow:inset 0 1px #002d8a,inset 0 -1px #3c7ee8;"
    yield ".caption", "border-radius:8px 8px 0 0;min-height:30px;"
    yield ".caption label", (
        'font-family:"Trebuchet MS","Liberation Sans",Sans;font-size:9.5pt;font-weight:bold;'
        "text-shadow:1px 1px #002078;")
    yield ".hero.calm, .panel, .paper", (
        "border:2px solid #0847c8;border-radius:8px 8px 4px 4px;"
        "box-shadow:inset 0 1px #ffffff,inset 0 -1px #d4d0c4,0 3px 8px rgba(0,24,84,.32);")
    yield ".side", (
        "background:linear-gradient(180deg,#e3ecfd,#d6dff7);border:1px solid #ffffff;"
        "border-radius:6px 6px 2px 2px;box-shadow:0 2px 6px rgba(0,22,74,.28);")
    yield ".side .caption", (
        "background:linear-gradient(to right,#ffffff 0%,#f1f5fe 45%,#c6d3f7 100%);"
        "border-radius:5px 5px 0 0;min-height:27px;"
        "box-shadow:inset 0 -1px #a6bce8,inset 0 1px #ffffff;")
    yield ".side .caption label, .side .caption .slash", (
        'font-family:Tahoma,"Liberation Sans",Sans;font-size:9pt;font-weight:bold;'
        "color:#17469e;text-shadow:none;")
    yield ".side button", "color:#144299;border-bottom-color:#c2d2f2;border-radius:3px;"
    yield ".side button:hover", "background:#eef4ff;border-color:#7fa7e8;box-shadow:none;"
    yield ".side button.current label.tag", "text-shadow:none;"
    yield ".card", "background:#faf9f4;border:1px solid #a6b7d4;border-radius:4px;box-shadow:inset 0 1px #ffffff;"
    yield ".card:hover", "background:#eef5ff;border-color:#5f8fd4;"
    yield ".card.selected", "background:#dce9ff;border-color:#316ac5;box-shadow:inset 4px 0 #316ac5;"
    yield "button, button.posture, combobox button", "border-radius:3px;border-color:#003c74;"
    yield ("button:not(.safe):not(.danger):not(.primary):not(.current):hover, "
           "button.posture:hover, combobox button:hover"), (
        "background:linear-gradient(#ffffff,#faf9f4 45%,#f1efe7 82%,#e3dfd4);border-color:#003c74;"
        "box-shadow:inset 0 0 0 2px #f8b330,inset 0 0 0 3px #fee39a;")
    yield ("button:not(.safe):not(.danger):not(.primary):not(.current):active:not(:disabled), "
           "button.posture:active:not(:disabled)"), (
        "background:linear-gradient(#e2e0d5,#eceae1 45%,#f5f4ee);border-color:#003c74;"
        "box-shadow:inset 1px 1px 2px #9a988e;")
    yield "button.primary:not(:disabled), .side button.current", (
        "border-color:#165912;border-radius:4px;"
        "box-shadow:inset 0 1px #d8ffb0,inset 0 3px #7cd855,inset 0 7px 5px #42a62b,inset 0 -3px 2px #14540e;")
    yield "button.primary:not(:disabled):hover, .side button.current:hover", (
        "background:linear-gradient(#348e29,#2c8322 36%,#237719 58%,#2f8624 86%,#1d6815);border-color:#165912;"
        "box-shadow:inset 0 0 0 2px #ffb838,inset 0 0 0 3px #ffe299;")
    yield "button.primary:not(:disabled) label, .side button.current label", "text-shadow:1px 1px #10420c;"
    # A green recovery control in the warning panel can look like a positive status.
    yield ".hero.caution button.primary:not(:disabled), .hero.critical button.primary:not(:disabled)", (
        f"background:{_LUNA_BLUE};border-color:#062672;box-shadow:inset 0 1px #6db1ff;")
    yield (".hero.caution button.primary:not(:disabled):hover, "
           ".hero.critical button.primary:not(:disabled):hover"), (
        f"background:{_LUNA_BLUE};border-color:#062672;"
        "box-shadow:inset 0 0 0 2px #ffb838,inset 0 0 0 3px #ffe299;")
    yield ".hero.caution button.primary:not(:disabled) label, .hero.critical button.primary:not(:disabled) label", (
        "text-shadow:1px 1px #002078;")
    yield "entry, treeview, textview, textview text", "background:#ffffff;border-color:#7f9db9;"
    yield "treeview:hover, row:hover", "background:#eaf2ff;"
    yield "treeview:selected, row:selected, entry selection, textview text selection", (
        "background:#316ac5;color:#ffffff;")
    yield "treeview header button", (
        "background:linear-gradient(#ffffff,#f5f4ee 80%,#e3e0d4);"
        "border-color:#ffffff #cbc7b8 #b5b1a2 transparent;border-radius:0;box-shadow:none;")
    yield "treeview header button:hover", (
        "background:linear-gradient(#ffffff,#faf9f4 80%,#eeeae0);box-shadow:inset 0 -2px #f9b119;")
    yield ".appearance .tab", (
        "border-radius:4px 4px 0 0;border-color:#919b9c;background:linear-gradient(#fcfcfa,#ece9de);")
    yield ".appearance .tab:checked", (
        "background:#ffffff;border-color:#919b9c;border-radius:4px 4px 0 0;"
        "box-shadow:inset 0 2px #e68b2c,inset 0 4px #ffc73c;")
    yield ".appearance .tab:checked label", f"color:{LUNA.colors.ink};"
    yield ".appearance .tab:checked:focus", f"outline-color:{LUNA.colors.focus};"
    yield "separator, paned > separator", "background:#c5c2b2;"
    yield "scrollbar, scrollbar trough", "background:#f3f2ec;border-color:#e2dfd6;"
    yield "scrollbar slider", (
        "background:linear-gradient(to right,#dce9fe,#bdd3fa 55%,#a2c1f6);"
        "border:1px solid #89a8dc;box-shadow:inset 1px 1px #ffffff;")
    yield "scrollbar slider:hover", (
        "background:linear-gradient(to right,#e7f0ff,#cde0fd 55%,#b2cdf8);border-color:#5f8fd4;")
    yield "check:checked, radio:checked", "background:#ffffff;border-color:#1c5180;color:#1f7c1b;"
    yield ".bezel", (
        "background:linear-gradient(#3882f0,#1655c7 52%,#0e3fa6);"
        "border-color:#0b3691;box-shadow:inset 0 1px #a6ceff;")
    yield ".footer", (
        "background:linear-gradient(#245edb,#1f57d1 22%,#1b52c9 84%,#1440a8);"
        "box-shadow:inset 0 1px #6db1ff,inset 0 2px #3f8cf3;border-color:#123991;")
    yield "progressbar trough", "background:#ffffff;border-color:#7f9db9;border-radius:3px;box-shadow:inset 1px 1px 2px #c8c5b8;"
    yield "progressbar progress", (
        "background:linear-gradient(rgba(255,255,255,.28),transparent 45%,rgba(12,72,8,.22)),"
        "repeating-linear-gradient(to right,#38a82e 0px,#2c8e22 8px,#ffffff 8px,#ffffff 10px);"
        "border-color:#1c6e18;border-radius:2px;box-shadow:inset 0 1px rgba(255,255,255,.55);")


def _luna_gallery():
    """XP-styled theme gallery tiles and pairing divider (excluded from the inspector drawer)."""
    yield ".theme-tile, .theme-tile:active", "border-color:#7f9db9;background:#faf9f4;"
    yield ".theme-tile:hover", (
        "border-color:#316ac5;background:#eef5ff;box-shadow:inset 0 0 0 2px #f8b330;")
    yield ".theme-tile:checked", "background:#316ac5;border-color:#0a3c9e;box-shadow:none;"
    yield ".pairing", "border-top-color:#c5c2b2;"


def _semantics(theme):
    c = theme.colors
    (_, _), (warn, caution), (bad, critical) = c.states
    yield ".tag, .side button label.tag", f"background:{c.hover};color:{c.ink};border-color:{c.edge};"
    for role, (ink, paper) in zip(("safe", "caution", "danger"), c.states):
        yield (f"label.{role}, label.badge.{role}, button.posture .value.{role}, "
               f"button label.{role}"), f"color:{ink};"
        yield f".tag.{role}, .side button label.tag.{role}", f"background:{paper};border-color:{ink};color:{ink};"
    for role, ink, paper in (("caution", warn, caution), ("critical", bad, critical)):
        yield f".hero.{role}, .review.{role}", f"background:{paper};border-color:{ink};"
        yield f".hero.{role} .heading, .hero.{role} image.state", f"color:{ink};"
    yield ".hero.critical, .review.critical", f"box-shadow:inset 4px 0 {bad};"
    yield ".pending", f"background:{caution};border-color:{warn};"
    yield ".pending .smallhead, button.caution label", f"color:{warn};"
    yield ".checklist .number", f"color:{bad};"
    # The unsaved-change diamond sits directly on the selected row. An alert
    # count has its own pale or dark badge and must retain its severity color.
    yield ".side button.current label.caution:not(.tag)", f"color:{c.on_primary};"


def _gallery(theme):
    c = theme.colors
    r = max(theme.radius - 3, 0)
    tile = f"background:{c.paper};border:2px solid {c.edge};border-radius:{r+3}px;padding:3px;box-shadow:none;"
    yield ".theme-tile, .theme-tile:active", tile
    yield ".theme-tile .sample", f"min-height:88px;border-radius:{r}px;background:{c.hover};"
    yield ".theme-tile label", f"color:{c.ink};font-size:10.5pt;font-weight:bold;text-shadow:none;"
    yield ".theme-tile:hover", f"background:{c.hover};border-color:{c.focus};"
    yield ".theme-tile:checked", f"background:{c.primary};border-color:{c.primary};box-shadow:none;"
    yield ".theme-tile:checked label", f"color:{c.on_primary};"
    yield ".theme-tile:focus", f"outline:2px solid {c.focus};outline-offset:-5px;"
    yield ".theme-tile:checked:focus", f"outline-color:{c.on_primary};"
    yield ".theme-tile .tick", "opacity:0;"
    yield ".theme-tile:checked .tick", "opacity:1;"
    yield ".pairing", f"border-top:1px solid alpha({c.edge},.58);padding-top:10px;"
    yield ".appearance .field", f"color:{c.muted};"
    yield ".appearance .tab:checked", f"background:{c.primary};border-color:{c.primary};box-shadow:none;"
    yield ".appearance .tab:checked label", f"color:{c.on_primary};"
    yield ".appearance .tab:checked:focus", f"outline-color:{c.on_primary};"
    yield ".screen .portrait .fade", (
        f"background:linear-gradient(to right,alpha({c.display},0) 64%,{c.display});")
    yield ".hero.critical .portrait", "opacity:.52;"
    yield ".screen .portrait", f"border-radius:{max(0, r-1)}px 0 0 {max(0, r-1)}px;"
    yield ".appearance .art-view", "padding-left:8px;padding-right:8px;"


def _inspector(theme):
    """Keep verdicts and step markers legible against each theme's own surfaces."""
    c = theme.colors
    r = max(0, theme.radius - 1)
    yield "", f"border-color:{c.edge};"
    yield ".status", f"border-radius:{r}px {r}px 0 0;border-left-color:{c.focus};"
    yield ".status.info", f"background:{c.hover};"
    yield ".status.info .heading, .status.info image, spinner", f"color:{c.focus};"
    yield ".cert, .blast, .note, .exact", f"color:{c.muted};background:{c.paper};border-color:{c.edge};"
    yield ".note", f"border-radius:0 0 {r}px {r}px;"
    yield ".step", f"background:{c.paper};border-bottom-color:alpha({c.edge},.55);"
    yield ".step .index", f"color:{c.muted};"
    yield ".exact .mono", f"background:{c.display};color:{c.light};border-radius:{r}px;"
    yield ".exact arrow, .exact > title", f"color:{c.ink};"
    yield "viewport, scrolledwindow", "background:transparent;"
    yield "scrollbar.vertical slider", f"background:{c.edge};"
    yield "scrollbar.vertical slider:hover", f"background:{c.focus};"
    yield "button.quiet", "background:none;border-color:transparent;box-shadow:none;"
    yield "button.quiet:hover", f"background:{c.hover};"
    yield "button.quiet label, button.quiet:disabled label", f"color:{c.muted};"
    for role, (ink, paper) in zip(("safe", "caution", "danger"), c.states):
        yield (f".status.{role}, .cert.{role}, .blast.{role}, .step.{role}"), (
            f"background:{paper};border-left-color:{ink};")
        yield f".status.{role} .heading, .status.{role} image", f"color:{ink};"
    warn, caution = c.states[1]
    yield ".note.caution", f"background:{caution};color:{warn};"


def inspector_stylesheet():
    """The separate clipboard UI uses the console palette without loading artwork."""
    chunks = []
    for key, theme in THEMES.items():
        if key == "classic":
            continue
        for rules in (_surfaces(key, theme), _controls(theme), _semantics(theme),
                      _luna() if key == "xp" else (), _inspector(theme)):
            chunks.extend(_rules(key, rules, drawer=True))
    return "".join(chunks).encode()


def stylesheet():
    """Compose one static sheet. Switching themes only changes one CSS class."""
    chunks = ["#hearth .console .workspace {margin:18px;}\n",
              "#hearth .console .side button {padding:6px 9px;}\n",
              "#hearth .console .side button:active {padding:7px 9px 5px;}\n",
              "#hearth .console .activity-actions button {padding-left:5px;padding-right:5px;}\n"]
    # Keep the fourth layer (copper glow) under the 128 px portrait even on wide displays.
    # The other layers of alloy.STYLE are the gloss, two grids and the dark base.
    chunks.append("#hearth .skin-classic .screen {background-size:auto,auto,auto,360px 100%,auto;"
                  "background-position:left center;background-repeat:no-repeat;}\n")
    for key, theme in THEMES.items():
        if key != "classic":
            for group in (_surfaces(key, theme), _controls(theme), _semantics(theme)):
                chunks.extend(_rules(key, group))
        chunks.extend(_rules(key, _gallery(theme)))
        if key == "xp":
            chunks.extend(_rules(key, _luna()))
            chunks.extend(_rules(key, _luna_gallery()))
    chunks.append("""
#hearth .console.compact .workspace {margin:9px;}
#hearth .console.compact .chrome {padding:3px 13px;min-height:46px;}
#hearth .console.compact .rail {min-height:6px;}
#hearth .console.compact .side button {padding:4px 7px;}
#hearth .console.compact .side button:active {padding:5px 7px 3px;}
#hearth .console.compact .theme-tile .sample {min-height:69px;}
#hearth .console.compact .appearance .tab {padding-left:7px;padding-right:7px;}
#hearth .console.compact .appearance button.combo {padding-left:8px;padding-right:8px;}
#hearth .console.compact .footer {padding:4px 12px;}
""")
    return "".join(chunks).encode()
