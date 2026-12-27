# SPDX-License-Identifier: GPL-2.0-only
"""Midnight Hi-Fi. Brushed faceplate, stepped stereo meters and a lathe-cut volume control."""
from math import cos, pi, sin

from studio import (TAU, ambient, bloom, box, camera, cylinder, finish, glow, label,
                    material, ring, softbox, transmit_light)

FRONT = (pi / 2, 0, 0)


def engraving(text, x, z, size, mat, y=-.003, **opts):
    label(text, (x, y, z), size, mat, FRONT, **opts)


def meter():
    bezel = material("Meter trim", "707c81", .98, .22)
    rubber = material("Gasket", "0a0d13", rough=.48)
    dark = material("Charcoal mask", "050910", rough=.4)
    crystal = transmit_light(material("Smoked cover", "a6c0c7", rough=.095, transmission=1.0), "d0e3ec")
    ink = glow("Lettering", "bbefea", 1.3)
    mint = glow("Fluorescent phosphor", "40ffb8", 2.4)
    amber = glow("Amber phosphor", "ffb52f", 2.05)
    red = glow("Peak phosphor", "ff4715", 1.6)
    off = glow("Idle phosphor", "123832", .61)
    box("Trim", (-2, -.016, .15), (4.26, .105, 2.02), bezel, .05)
    box("Gasket", (-2, -.074, .15), (4.19, .092, 1.96), rubber, .035)
    box("Fluorescent display", (-2, -.129, .15), (4.08, .041, 1.88), dark, .018)
    box("Meter glass", (-2, -.219, .15), (4.04, .02, 1.83), crystal, .009)
    engraving("SPECTRUM", -3.14, .866, .149, ink, -.16, spacing=1.25)
    engraving("STEREO", -.85, .866, .137, mint, -.16, spacing=1.2)
    heights = [4, 7, 8, 6, 9, 10, 8, 6, 5, 3, 4, 6, 7, 5, 6, 4, 3, 2,
               4, 5, 7, 8, 6, 5, 3, 2, 4, 6, 7, 4, 3, 2, 1]
    for i, height in enumerate(heights):
        x = -3.76 + i * .11
        for j in range(11):
            mat = (red if j >= 10 else amber if j >= 8 else mint) if j < height else off
            box("Phosphor", (x, -.163, -.408 + j * .103), (.083, .012, .068), mat)
    for i, hz in enumerate(("63", "125", "250", "500", "1k", "2k", "4k", "8k", "16k")):
        engraving(hz, -3.76 + i * .44, -.594, .102, ink, -.161)


def knob():
    rim = material("Diamond cut edge", "c6c5c5", .995, .145)
    paint = material("Graduation", "ccd9dc", rough=.4, emission="a7b2bc", strength=.22)
    rubber = material("Knurl", "15171a", .41, .46)
    black = material("Black anodized", "090b0f", .37, .323)
    edge = material("Milled bevel", "77828b", .9, .29)
    silver = finish(material("Turned aluminum", "a0a8af", .95, .324), 108, .1, .00065)
    lamp = glow("Indicator", "6affc2", 2.94)
    x, z = 1.86, -.02
    for radius, y, depth, mat, bevel in ((1.12, -.015, .075, black, .024),
                                          (1.01, -.09, .14, rubber, .035),
                                          (.981, -.365, .489, edge, .039),
                                          (.982, -.597, .06, rim, .019),
                                          (.944, -.633, .035, silver, .013)):
        cylinder("Volume", (x, y, z), radius, depth, mat, bevel, FRONT, 192)
    ring("Volume light surround", (x, -.063, z), 1.057, .011, lamp, FRONT)
    ring("Lapped edge", (x, -.653, z), .934, .012, rim, FRONT)
    for i in range(1, 64):
        ring("Hairline", (x, -.6502, z), i * .0145, .0014, edge, FRONT, 160)
    for i in range(108):
        a = TAU * i / 108
        box("Knurled grip", (x + .98 * sin(a), -.366, z + .98 * cos(a)), (.023, .35, .019),
            rubber, .006, (0, a, 0))
    for i in range(61):
        a = (-.805 + 1.61 * i / 60) * pi
        major = i % 5 == 0
        box("Graduation", (x + 1.24 * sin(a), -.004, z + 1.24 * cos(a)),
            (.024 if major else .012, .005, .136 if major else .064), paint, rot=(0, a, 0))
        if i % 10 == 0:
            engraving(("MIN", "10", "20", "30", "40", "50", "MAX")[i // 10],
                      x + 1.428 * sin(a), z + 1.428 * cos(a), .118, paint)
    a = -.74
    for r, w, y, mat in ((.74, .072, -.658, black), (.746, .036, -.666, lamp)):
        box("Index", (x + r * sin(a), y, z + r * cos(a)), (w, .012, .277),
            mat, .005, (0, a, 0))
    engraving("VOLUME", x, -1.372, .122, paint, spacing=1.42)


def receiver():
    ambient("405273", .51)
    camera((-3.6, -12.5, 1.75), (.03, -.08, 0), 8.76, aperture=.39, focus=(.61, -.46, .03), roll=-.048)
    face = finish(material("Black brushed aluminum", "343d47", .76, .42), 77, .185, .0038, (.03, .4, 1.))
    key = finish(material("Keys", "4e555e", .89, .257), 67, .099, .0021, (.04, .2, 1.))
    recess = material("Shadow", "080c12", rough=.5)
    white = material("Screen print", "e5ecec", rough=.39, emission="b9c2d1", strength=.18)
    box("Front panel", (0, .33, 0), (18, .66, 4.4), face, .07)
    for i in range(4):
        x = -3.56 + 1.047 * i
        box("Recess", (x, -.02, -1.32), (.963, .075, .305), recess, .032)
        box("Key", (x, -.123, -1.32), (.895, .205, .229), key, .032)
        engraving(("CD", "TAPE", "AUX", "DIRECT")[i], x, -1.32, .101, white, -.229, spacing=1.2)
    for i in range(25):
        box("Vent", (4.24 + .12 * i, -.001, 0), (.055, .02, 2.85), recess, .01)
    meter()
    knob()
    softbox("Left reflection", (-5.6, -3., 2.1), (1.85, -.38, 0), 1.27, 5., 145, "cef5ff", -.3)
    softbox("Dial contour", (3.76, -.9, 3.8), (1.85, -.3, 0), 4.21, .72, 256, "f1fffb", .26)
    softbox("Mint return", (-1.6, -3.1, -2.7), (1.8, -.36, .2), 4.2, .47, 84, "4bedc0")
    softbox("Baffle", (4.62, -3.5, -.87), (1.84, -.4, 0), .86, 3.8, 108, "ffe2c4", -.35)
    bloom(.85, -.58, 6)
