# SPDX-License-Identifier: GPL-2.0-only
"""Classic. Die-cast version of the HearthAV mark on a ribbed equipment case."""

import bpy

from studio import ambient, bloom, box, camera, finish, glow, material, softbox

# Quadratic and cubic paths from our desktop icon, in its 128 × 144 design grid.
SHIELD = ((64, 2), (122, 23), (122, 60), (122, 113, 64, 142), (6, 113, 6, 60), (6, 23))
FIRE = ((65, 113), (40, 113, 31, 95, 34, 78), (36, 68, 46, 58), (45, 71, 52, 75),
        (53, 61, 71, 54, 60, 28), (94, 44, 84, 74), (92, 72, 95, 59), (107, 92, 87, 113, 65, 113))
CORE = ((65, 113), (52, 112, 47, 98, 55, 85), (55, 92, 60, 94),
        (61, 85, 72, 81, 68, 69), (82, 81, 85, 111, 65, 113))


def casting(name, path, scale, base, depth, edge, mat):
    """Lay the enamel in successive open-faced castings with a rolled lip."""
    def point(x, y):
        return (x - 64) * scale / 50, (72 - y) * scale / 50, 0

    def quadratic(p, q):
        return tuple((a + 2 * b) / 3 for a, b in zip(p, q))

    data = bpy.data.curves.new(name, 'CURVE')
    data.dimensions = '2D'
    data.resolution_u = 24
    data.fill_mode = 'BOTH'
    data.extrude = depth / 2
    data.bevel_depth = edge
    data.bevel_resolution = 7
    spline = data.splines.new('BEZIER')
    spline.use_cyclic_u = True
    segments = path if path[-1][-2:] == path[0] else path + path[:1]
    spline.bezier_points.add(len(segments) - 2)
    points = spline.bezier_points
    for p, seg in zip(points, segments):
        p.co = point(*seg[-2:])
        p.handle_left_type = p.handle_right_type = "VECTOR"
    for i, seg in enumerate(segments[1:]):
        if len(seg) == 2:
            continue
        a, b = points[i], points[(i + 1) % len(points)]
        a.handle_right_type = b.handle_left_type = 'FREE'
        h = point(*seg[:2])
        a.handle_right = quadratic(a.co, h) if len(seg) == 4 else h
        b.handle_left = quadratic(b.co, h) if len(seg) == 4 else point(*seg[2:4])
    data.materials.append(mat)
    obj = bpy.data.objects.new(name, data)
    bpy.context.collection.objects.link(obj)
    obj.location.z = base + depth / 2


def hearth():
    ambient("f6cfc5", .12)
    camera((3.2, -5.2, 10.6), (.03, .012, .245), 8.36, aperture=.29,
           focus=(.01, -.04, .412), roll=-.34)
    wine = finish(material("Anodized oxblood", "4c2131", .76, .367), 124, .31, .006, (1, .08, 1))
    shadow = material("Grille", "130e1b", .41, .46)
    jet = material("Vitreous enamel", "200e20", .26, .306, coat=.79)
    copper = finish(material("Rose gold", "ffc08d", .91, .185), 152, .114, .003, (1, .04, 1))
    metal = material("Bright nickel", "ddd2c6", .95, .129)
    led = glow("Filament", "ff5520", 3.75)
    glass = material("Cinnabar glass", "cf1e04", .28, .19, coat=.51, emission="ff3606", strength=.735)
    amber = material("Hot amber", "ff9f22", .23, .19, coat=.55, emission="ffb91b", strength=2.3)
    box("Housing", (0, 0, -.155), (18, 12, .29), shadow)
    box("Fascia", (0, 0, .013), (4.46, 12, .086), wine, .038)
    for side in (-1, 1):
        box("Reveal", (side * 2.269, 0, .003), (.042, 12, .029), led, .011)
        for i in range(19):
            x = side * (2.424 + i * .196)
            box("Machined fin", (x, 0, .044), (.142, 12, .16), wine, .026)
        softbox("Ember reflection", (side * 2.269, .1, .148),
                (side * 2.15, 0, -.03), .094, 5., 1.45, "ff4f15")
    casting("Foot", SHIELD, 1.022, .064, .039, .037, shadow)
    casting("Bezel", SHIELD, 1., .126, .127, .049, metal)
    casting("Rim", SHIELD, .913, .264, .034, .014, copper)
    casting("Inset", SHIELD, .87, .301, .032, .017, jet)
    casting("Cloison", FIRE, 1.01, .334, .023, .021, copper)
    casting("Fire", FIRE, .965, .363, .02, .011, glass)
    casting("Heart", CORE, .951, .391, .016, .009, amber)
    softbox("Pale strip", (-4, 1, 4), (0, 0, .22), 1.4, 5.4, 131, "fbe8e7", .55)
    softbox("Top", (-1., 3.7, 2.2), (0, 0, .41), 3., .46, 108, "ff9c4f", -.32)
    softbox("Bottom", (1.5, -5.1, 1.9), (0, 0, .31), 4.1, .28, 114, "ffe1cb", .05)
    softbox("Right fill", (4.1, .42, 1.8), (0, 0, .23), 1.26, 3.1, 147, "ff955e", .39)
    bloom(1.16, -.6)
