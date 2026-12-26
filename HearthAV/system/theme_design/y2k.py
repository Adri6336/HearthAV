# SPDX-License-Identifier: GPL-2.0-only
"""A cast, twisted ribbon and soft-box reflections in two inks."""
from math import sin, cos

from mathutils import Vector

from studio import TAU, ambient, bloom, box, camera, curve, glow, material, mesh, palette, softbox, sphere


def ribbon(mat):
    """Sweep an elliptical tube through a trefoil and rotate its section as it bends."""
    def path(t):
        return Vector((.61 * (sin(t) + 2 * sin(2 * t)), -.54 * sin(3 * t),
                       .46 * (cos(t) - 2 * cos(2 * t)) + .24))

    n, m = 400, 60
    vertices, faces = [], []
    for i in range(n):
        t = TAU * i / n + .26
        center = path(t)
        tangent = (path(t + .0001) - path(t - .0001)).normalized()
        lateral = tangent.cross(Vector((0, 1, 0))).normalized()
        normal = tangent.cross(lateral)
        twist = .54 * cos(3 * t + .64) + .48
        x = lateral * cos(twist) + normal * sin(twist)
        y = normal * cos(twist) - lateral * sin(twist)
        for j in range(m):
            a = TAU * j / m
            p = center + (.245 + .046 * cos(3 * t)) * cos(a) * x + .135 * sin(a) * y
            vertices.append(p)
            f, g = i * m, ((i + 1) % n) * m
            k = (j + 1) % m
            faces.append((f + j, f + k, g + k, g + j))
    return mesh("Continuous cast ribbon", vertices, faces, mat)


def chrome():
    ambient("36317e", .74)
    camera((0, -11, .2), (0, 0, .08), 8.3, roll=-.155)
    mirror = material("Rhodium", "dee6ff", .995, .087, coat=.21)
    tinted = material("Violet vacuum coating", "785abf", .93, .078, coat=.46)
    backdrop = palette("Black pearl", ((.04, "0a071e"), (.25, "132454"), (.49, "190b34"),
                                        (.76, "440d37"), (.96, "11061d")))
    ribbon(mirror)
    box("Cyclorama", (0, 3.6, .1), (13, .4, 14), backdrop)
    cyan = glow("Cyan tube", "20fcff", 3)
    pink = glow("Pink tube", "ff086d", 3.1)
    white = glow("Specular strip", "e7deff", 2.6)
    for i, (radius, slope, phase, tube, finish) in enumerate((
            (3.56, .058, .21, .032, mirror), (3.86, .058, .21, .008, cyan),
            (3.63, .083, .21, .004, white), (3.49, .11, .21, .009, pink),
            (4.92, -.12, .06, .016, tinted), (4.97, -.13, .06, .005, pink))):
        points = [(radius * cos(t), 1.12 * sin(t), slope * radius * cos(t) + phase * sin(t) - .1)
                  for t in (TAU * j / 256 for j in range(256))]
        curve(f"Orbit {i}", points, tube, finish, loop=True)
    for i, (x, y, z, r) in enumerate(((-2.34, -.2, .49, .34), (-2.83, .17, .26, .093),
                                     (2.58, -.11, -.55, .4), (2.12, .35, -.91, .12),
                                     (3.45, .53, .46, .08), (-3.8, .23, 1.34, .21),
                                     (-1.69, .32, -.77, .089), (2.2, 0, .56, .11))):
        sphere("Mercury", (x, y, z), r, mirror if i % 3 != 1 else tinted, segments=72)
    target = (0, 0, 0)
    softbox("Key", (-1, -3.2, 4.4), target, 8, .93, 286, "eff6ff", -.31)
    softbox("Cold edge", (-4.7, .12, 1.3), target, 1.35, 5.5, 356, "01eafe", -.41)
    softbox("Warm edge", (4.8, -.32, -.42), target, 2.05, 5.8, 420, "ff007d", .23)
    softbox("Rim", (1, 2.2, 3.4), target, 6.6, .28, 430, "b994ff", .1)
    softbox("Base", (-.2, -.68, -3.9), target, 7, 1.64, 385, "6831ff", .16)
    softbox("Slash", (1.2, -4.9, -1.65), target, 5, .24, 152, "e5f1ff", .28)
    softbox("Front left", (-2.65, -3.7, -.06), target, .5, 4.1, 138, "36d9ff", -.77)
    softbox("Front right", (3.55, -3.72, .7), target, .38, 4.8, 156, "ff49db", -.77)
    softbox("Soft reflection", (0, -2, 5.4), target, 7.4, 5, 115, "9eabff", -.34)
    softbox("Blue fill", (-2, -4.1, -3.1), target, 5.3, 3, 86, "8784ff", -.3)
    bloom(1.6, -.77)
