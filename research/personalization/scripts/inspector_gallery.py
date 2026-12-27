#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create an offline gallery and contact sheet from the seven real GTK inspector captures."""
import argparse
from base64 import b64encode
import io
import json
from pathlib import Path
import struct
import sys
from zipfile import ZipFile, ZipInfo

LAB = Path(__file__).resolve().parents[1]
HEARTH = LAB.parents[1] / "HearthAV"
sys.path.insert(0, str(HEARTH / "src/desktop_ui"))
from desktop_themes import THEMES

MODES = {
    "review": "Review changes", "read": "Low risk", "caution": "Use caution",
    "danger": "Dangerous", "critical": "Critical risk", "incomplete": "Check incomplete",
}
ICON = HEARTH / "system/hearthav.svg"


def captures(folder):
    """Only consume the expected fixture names and 2× native frames."""
    items = {}
    for key, theme in THEMES.items():
        slug = "neon" if key == "y2k" else key
        for mode in MODES:
            path = folder / f"{slug}-{mode}.png"
            data = path.read_bytes()
            if not data.startswith(b"\x89PNG\r\n\x1a\n") or data[16:24] != struct.pack(">II", 836, 1360):
                raise ValueError(f"Expected an 836 by 1360 GTK capture at {path}")
            items[theme.name, mode] = data
    return items


def sheet(frames, dest):
    """Arrange the unaltered review captures in two centered rows."""
    import cairo
    import gi
    gi.require_version("Pango", "1.0")
    gi.require_version("PangoCairo", "1.0")
    gi.require_version("Rsvg", "2.0")
    from gi.repository import Pango, PangoCairo, Rsvg

    width, height = 1904, 1696
    output = cairo.ImageSurface(cairo.FORMAT_RGB24, width, height)
    ctx = cairo.Context(output)

    def ink(color, opacity=1.):
        ctx.set_source_rgba(*(v / 255 for v in bytes.fromhex(color.lstrip("#"))), opacity)

    def text(value, x, y, size, weight="Medium", color="#162032", right=False):
        line = PangoCairo.create_layout(ctx)
        line.set_font_description(Pango.FontDescription(f"Inter {weight} {size}px"))
        line.set_text(value, -1)
        w, h = line.get_pixel_size()
        ink(color)
        ctx.move_to(x - w if right else x, round(y - h / 2))
        PangoCairo.show_layout(ctx, line)

    ink("#eef1f5")
    ctx.paint()
    rect = Rsvg.Rectangle()
    rect.x, rect.y, rect.width, rect.height = 52, 36, 56, 63
    Rsvg.Handle.new_from_file(str(ICON)).render_document(ctx, rect)
    text("HearthAV", 128, 69, 39, "Bold")
    text("/", 339, 69, 36, "Regular", "#99a3b1")
    text("Bash inspector", 376, 69, 39, "Medium")
    text("Simulated review  ·  No clipboard access", width - 56, 69, 24, color="#485466", right=True)
    ink("#c7ced8")
    ctx.rectangle(56, 130, width - 112, 2)
    ctx.fill()
    for i, theme in enumerate(THEMES.values()):
        row, column = divmod(i, 4)
        x = 56 + 458 * column + row * 229
        y = 212 + row * 764
        ink(theme.colors.primary)
        ctx.arc(x + 11, y - 36, 10, 0, 6.284)
        ctx.fill()
        text(theme.name, x + 35, y - 36, 25, "SemiBold")
        for pad in range(1, 14):
            ink("#071928", .012)
            ctx.rectangle(x - pad, y + 6 - pad, 418 + 2 * pad, 680 + 2 * pad)
            ctx.fill()
        panel = cairo.ImageSurface.create_from_png(io.BytesIO(frames[theme.name, "review"]))
        ctx.save()
        ctx.translate(x, y)
        ctx.scale(.5, .5)
        ctx.set_source_surface(panel, 0, 0)
        ctx.get_source().set_filter(cairo.FILTER_BEST)
        ctx.paint()
        ctx.restore()
    output.write_to_png(str(dest))


def uri(data, mime="png"):
    return "data:image/" + mime + ";base64," + b64encode(data).decode("ascii")


def gallery(frames, dest):
    source = (LAB / "gui/inspector_gallery.html").read_text(encoding="utf-8")
    items = [{"name": t.name, "accent": t.colors.primary, "images": {
        mode: uri(frames[t.name, mode]) for mode in MODES}} for t in THEMES.values()]
    source = source.replace("{{icon}}", uri(ICON.read_bytes(), "svg+xml"))
    model = json.dumps(dict(themes=items, modes=MODES), ensure_ascii=False).replace("<", r"\u003c")
    dest.write_text(source.replace("{{model}}", model), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("frames", type=Path)
    parser.add_argument("--sheet", type=Path)
    parser.add_argument("--html", type=Path)
    parser.add_argument("--zip", type=Path)
    args = parser.parse_args()
    if not any((args.sheet, args.html, args.zip)):
        parser.error("Specify --sheet, --html, or --zip")
    frames = captures(args.frames)
    if args.sheet:
        sheet(frames, args.sheet)
    if args.html:
        gallery(frames, args.html)
    if args.zip:
        with ZipFile(args.zip, "w") as package:
            for (theme, key), content in frames.items():
                package.writestr(ZipInfo(f"{theme}/{MODES[key]}.png"), content)


if __name__ == "__main__":
    main()
