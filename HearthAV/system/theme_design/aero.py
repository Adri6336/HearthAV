# SPDX-License-Identifier: GPL-2.0-only
"""Frutiger Aero, a macro lens on dew and fresh grass above a blue pool."""
from math import pi, sin
from random import Random

from mathutils import Vector

from studio import ambient, bloom, box, camera, curve, finish, glow, material, mesh, palette, softbox, sphere, transmit_light


def blade(name, surface, base, tip, width, arch, curl, tilt, ribs=0):
    """Taper a folded, ribbed blade. Return a point sampler so the dew touches its surface."""
    start = Vector(base)
    span = Vector(tip) - start

    def point(t, k=0.):
        half = width * (.29 + .71 * sin(pi * (.1 + .9 * t)) ** .65) * (1 - t ** 6)
        point = start + span * t
        point.y += half * k + curl * sin(t * pi)
        point.z += arch * sin(t * pi) + half * (k * tilt + .13 * abs(k) + .02 * k ** 2)
        if ribs:
            point.z += .0031 * sin(k * ribs * pi)
        return point

    n, m = (128, ribs * 4) if ribs else (28, 8)
    vertices = [point(i / n, j * 2 / m - 1) for i in range(n + 1) for j in range(m + 1)]
    faces = [(i, i + m + 1, i + m + 2, i + 1)
             for row in range(n) for i in range(row * (m + 1), row * (m + 1) + m)]
    mesh(name, vertices, faces, surface)
    return point


def garden():
    rng = Random(813)
    ambient("b6e8ff", .78)
    camera((0, -9, 1.97), (0, 0, .235), 7.3, aperture=.107, focus=(-.31, -.25, .5), roll=-.055)
    sky = palette("Daybreak", ((.15, "0086c8"), (.36, "07bffa"), (.47, "e6ffff"),
                               (.62, "4cdbff"), (.85, "0089f2"), (.98, "0055cd")), axis="Z")
    box("Horizon", (0, 10, -1.68), (20, .1, 8), sky)
    water = finish(material("Pool", "018ed5", .34, .12, coat=.65), 7, .28, .036, (1, 5, 1))
    box("Rippled water", (0, 2, -1.5), (32, 20, .04), water)
    glass = material("Dew", "efffff", rough=.018, transmission=1, ior=1.333, coat=.065)
    transmit_light(glass, "618ba9")
    green = finish(material("Blade", "73cb02", rough=.37, coat=.25), 34, .16, .004,
                   (.012, .76, .09), colors=("04581c", "8bd50b"))
    vein = material("Midrib", "b0eb19", rough=.35)
    sunlit = material("Sunlit edge", "d6fa2a", rough=.31, emission="bad602", strength=.29)
    deep = material("Deep green", "2c8909", rough=.5)
    pale = material("Meadow", "88d210", rough=.48)
    # The main leaf sweeps up from lower left. The front lip catches the low light.
    sample = blade("Spear leaf", green, (-5.2, .18, -1.6), (4.8, .31, .32), .86, .585, -.195, .34, ribs=37)
    for k, r, surface in ((-.984, .009, sunlit), (-.03, .011, vein), (.97, .006, sunlit)):
        curve("Filament", [sample(t / 150, k) for t in range(151)], r, surface)
    for i in range(25):
        k = rng.uniform(-.97, .97)
        curve("Fine veins", [sample(t / 100, k) for t in range(5, 94)], .0019, vein)
    drops = [(.495, .12, .625), (.653, .1, .28), (.72, -.24, .126), (.31, .18, .218),
             (.252, -.54, .114), (.827, .12, .14), (.192, -.17, .122)]
    for _ in range(85):
        t, k, r = rng.uniform(.1, .91), rng.uniform(-.92, .92), rng.uniform(.012, .068)
        if all((sample(t, k) - sample(t2, k2)).length > (r + r2) * 1.12 for t2, k2, r2 in drops):
            drops.append((t, k, r))
    for i, (t, k, r) in enumerate(drops):
        surface = sample(t, k)
        across = sample(t, k + .01) - surface
        normal = (sample(t + .001, k) - surface).cross(across).normalized()
        pos = surface + normal * (.725 * r)
        drop = sphere("Water bead", pos, r, glass, (1, .996, .923), 128 if i < 7 else 24)
        drop.rotation_euler = normal.to_track_quat('Z', 'Y').to_euler()
    # Out-of-focus background and grazing-light reflections, all at real depth.
    for i in range(14):
        side = (-1, 1)[i % 2]
        z = rng.uniform(-.9, 1.44)
        blade("Grass", (green, pale, deep)[i % 3],
              (side * rng.uniform(4.6, 8.5), rng.uniform(1.3, 4), -1.48),
              (side * rng.uniform(1.1, 5.9), rng.uniform(2, 5), z),
              rng.uniform(.05, .23), rng.uniform(-.37, .61), .4, rng.uniform(-1, 1))
    blade("Reflected blade", pale, (-5.6, 2.1, -1.38), (-.97, 1.8, .17), .36, .41, .13, .56)
    blade("Shaded grass", deep, (-5.4, 2.3, -1.38), (-2.02, 2.3, 1.5), .18, .65, .46, .66)
    blade("Reed", deep, (6.3, 3.1, -1.54), (.7, 3.45, -1.23), .29, .23, .33, .72)
    blade("Reed", pale, (6.6, 3.43, -1.64), (1.1, 3.77, -1.12), .33, .22, .15, .7)
    blade("Grass", deep, (-6.2, 3.14, -1.5), (-1.66, 3.53, -.13), .24, .32, .07, .41)
    blade("Grass", pale, (6.85, 3.51, -1.8), (2.81, 4.1, 1.53), .13, .16, -.12, .52)
    sun = glow("Reflected sun", "ffffe9", 3.)
    soft = glow("Daylight", "c4fff8", 2.8)
    for i in range(64):
        y = rng.uniform(3.2, 8.3)
        z = rng.uniform(-1.5, .25) if i < 42 else rng.uniform(-.11, 1.8)
        x = rng.uniform(-6.7, 6.7)
        sphere("Distant sparkle", (x, y, z), rng.uniform(.011, .047), sun if i % 3 else soft, segments=12)
    for pos, radius, color in [((-1.4, 4.44, .34), .046, soft), ((-2.5, 3.88, .51), .04, sun),
                               ((-2.65, 4.02, .39), .017, sun), ((3.43, 4.34, -.24), .027, sun)]:
        sphere("Specular highlight", pos, radius, color, segments=12)
    for i in range(31):
        sphere("Sun on the water", (rng.uniform(-5, 4.7), rng.uniform(.6, 4.2), -1.43),
               rng.uniform(.011, .058), soft, (1.62, 1., .53), 12)
    softbox("Warm sun", (-3.8, 1, 5), (0, 0, 0), 1.3, 1.3, 323, "fffadd")
    softbox("Cloud", (1.3, -.55, 4), (0, 0, .2), 4.7, 1.25, 145, "f2ffff", .32)
    softbox("Reflected sky", (-2.65, -2.6, 2.5), (-.35, 0, .35), 1.5, 2, 81, "faffff", -.32)
    softbox("Skim", (3.9, .65, 1.6), (-.3, 0, .14), 1.5, .35, 112, "e6fffc", -.32)
    softbox("Visible cloud", (2, -4.5, 1.6), (0, 0, .3), 2.8, 1.1, 112, "dddfff", -.52)
    bloom(1.22, -.59, 7)
