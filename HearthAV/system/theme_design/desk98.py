# SPDX-License-Identifier: GPL-2.0-only
"""Desktop '98: a low-angle studio photograph of an original sculpted keyboard."""
from math import cos, pi, sin

from studio import ambient, box, camera, cylinder, finish, glow, label, material, mesh, softbox


def keycap(x, y, legend, resin, dye, units=1):
    """Loft the skirt, the draft angle for ejection, the rolled top and the printing land."""
    path = []
    for i, (sx, sy) in enumerate(((1, 1), (-1, 1), (-1, -1), (1, -1))):
        for j in range(8):
            a = (i + j / 7) * pi / 2
            path.append((sx, sy, cos(a), sin(a)))
    profiles = [(.442, .05, -.02), (.466, .05, .006), (.468, .049, .046),
                (.412, .065, .348), (.393, .076, .429), (.382, .071, .447),
                (.366, .067, .454), (.322, .057, .451), (.297, .045, .444),
                (.272, .026, .442)]
    vertices, faces = [], []
    n = len(path)
    for layer, (size, radius, z) in enumerate(profiles):
        for j, (sx, sy, dx, dy) in enumerate(path):
            px = x + sx * (size - radius + (units - 1) * .5) + dx * radius
            py = y + sy * (size - radius) + dy * radius
            vertices.append((px, py, z))
            if layer:
                after = (j + 1) % n
                offset = (layer - 1) * n
                faces.append((offset + j, offset + after, offset + n + after, offset + n + j))
    faces.append(tuple(range(len(vertices) - n, len(vertices))))
    mesh("Double-shot keycap", vertices, faces, resin)
    rows = legend.split("/") if legend != "/" else [legend]
    for i, row in enumerate(rows):
        label(row, (x - .244 - (units - 1) / 2, y + .132 - i * .17, .443),
              .178 if len(row) <= 4 else .151, dye, align="LEFT")


def keyboard():
    ambient("8cabae", .55)
    camera((3.4, -7.6, 6.33), (0, .015, .33), 5.55, aperture=.16, focus=(0, -.12, .46), roll=-.025)
    case = finish(material("Warm ABS", "bdb8a5", rough=.42), 128, .31, .0019)
    almond = finish(material("Almond PBT", "dfdaca", rough=.47), 208, .22, .0017)
    grey = finish(material("Putty PBT", "a6a297", rough=.45), 197, .21, .0018)
    teal = finish(material("Petrol PBT", "007f83", rough=.38), 219, .28, .0015)
    dark = material("Switch cavity", "17171b", rough=.45)
    black = material("Carbon dye", "191b1f", rough=.5)
    ivory = material("Ivory print", "fffce7", rough=.43)
    box("Keyboard tray", (0, .2, -.26), (15, 7.5, .45), case, .16)
    for x, y, w, h in ((0, -.5, 3., 2.), (0, 1.45, 3., 1.), (4.41, -1., 4.8, 4.), (-4.41, -1., 4.8, 4.)):
        box("Recess", (x, y, -.023), (w + .05, h + .05, .06), dark, .029)
    for x, words in enumerate((("Print/Screen", "Insert", "Delete"),
                               ("Scroll/Lock", "Home", "End"),
                               ("Pause/Break", "Page/Up", "Page/Down"))):
        for y, legend in zip((1.45, 0, -1), words):
            home = legend == "Home"
            keycap(x - 1, y, legend, teal if home else grey if y == 1.45 else almond,
                   ivory if home else black)
    for x, legends in enumerate((("Num/Lock", "7/Home", "4", "1/End"), ("/", "8", "5", "2"), ("*", "9", "6", "3"))):
        for i, legend in enumerate(legends):
            keycap(2.55 + x, .47 - i, legend, grey if not i else almond, black)
    keycap(-3.06, .47, "Backspace", grey, black, 2)
    keycap(-2.82, -.53, "Enter", grey, black, 1.5)
    keycap(-3.31, -1.53, "Shift", grey, black, 2.5)
    keycap(-3.07, 1.87, "F12", grey, black)
    for i, status in enumerate(("Num Lock", "Caps Lock", "Scroll Lock")):
        x = 2.44 + i * .94
        label(status, (x, 1.28, -.033), .118, black)
        cylinder("Light pipe", (x, 1.54, -.031), .071, .023, dark, .005)
        led = glow("Phosphor", "97ff35", 2.1) if i == 0 else material("Dull plastic", "23341f")
        cylinder("Indicator", (x, 1.54, -.021), .048, .024, led, .008)
    for y in (2.34, 2.46, 2.58, 2.7):
        box("Grille", (0, y, -.034), (13, .04, .003), black)
    softbox("Late sunlight", (-2.5, 2.1, 4.3), (0, 0, .2), 2.9, 2.2, 210, "ffe7cd")
    softbox("Window", (-3.8, -1.5, 3.8), (0, 0, .3), 3.1, 4.6, 166, "cef6ff")
    softbox("Monitor", (5.4, 1.9, 2), (0, 0, 0), 4.5, 2, 178, "61dbff")
