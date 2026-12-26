# SPDX-License-Identifier: GPL-2.0-only
"""Tangerine. Translucent MiniDisc shells, pressed shutters and optical media."""
from math import pi

import bpy

from studio import (ambient, box, camera, cylinder, finish, label, linear, material, ring, softbox,
                    transmit_light)


def highlights(knee=.52):
    """Roll off the bright softbox reflections without darkening the rest of the exposure."""
    scene = bpy.context.scene
    scene.use_nodes = True
    tree = scene.node_tree
    tree.nodes.clear()
    source = tree.nodes.new('CompositorNodeRLayers')
    output = tree.nodes.new('CompositorNodeComposite')

    def mix(mode, a, b):
        node = tree.nodes.new('CompositorNodeMixRGB')
        node.blend_type = mode
        node.inputs[0].default_value = 1.
        tree.links.new(a, node.inputs[1])
        if isinstance(b, float):
            node.inputs[2].default_value = (b, b, b, 1.)
        else:
            tree.links.new(b, node.inputs[2])
        return node.outputs[0]

    # In linear light, t = max(channel - knee, 0). Subtract t²/(1 - knee + t).
    # This leaves the slope continuous at the knee and approaches white smoothly.
    image = source.outputs['Image']
    t = mix('LIGHTEN', mix('SUBTRACT', image, knee), 0.)
    correction = mix('DIVIDE', mix('MULTIPLY', t, t), mix('ADD', t, 1. - knee))
    tree.links.new(mix('SUBTRACT', image, correction), output.inputs['Image'])


def optical():
    """Thin diffraction tints under the translucent lid."""
    mat = material("Polycarbonate", "b6aaa4", .67, .235, coat=.42)
    tree = mat.node_tree
    coords = tree.nodes.new("ShaderNodeTexCoord")
    polar = tree.nodes.new("ShaderNodeTexGradient")
    polar.gradient_type = 'RADIAL'
    ramp = tree.nodes.new("ShaderNodeValToRGB")
    colors = ("b5bad5", "728abc", "e2ecbc", "ffba79", "d798ad", "fcf9e1", "8695b3", "7dcac7",
              "d4e7c4", "f29b79", "a59dc3", "b5bad5")
    stops = ramp.color_ramp.elements
    stops[0].color = (*linear(colors[0]), 1.)
    stops[1].color = (*linear(colors[-1]), 1.)
    for i, color in enumerate(colors[1:-1], 1):
        stops.new(i / (len(colors) - 1)).color = (*linear(color), 1.)
    tree.links.new(coords.outputs["Object"], polar.inputs[0])
    tree.links.new(polar.outputs[0], ramp.inputs[0])
    tree.links.new(ramp.outputs[0], tree.nodes["Principled BSDF"].inputs["Base Color"])
    return mat


def disc(color, rim, number, position, angle):
    resin = transmit_light(material("Clear lid", color, rough=.085, transmission=.91,
                                    coat=.34, ior=1.47), color)
    plastic = material("Injected rim", rim, rough=.224, coat=.64)
    grey = material("Latch", "2b2429", .41, .32)
    metal = finish(material("Brushed shutter", "d7d8d9", .86, .23), 162, .15, .0028, (1, .04, .6))
    light = material("Polished alloy", "eeece2", .89, .16)
    foil = material("Label", "fff6e3", rough=.37)
    start = set(bpy.context.scene.objects)
    box("Shell", (0, 0, .086), (3.38, 3.2, .17), plastic, .064)
    cylinder("Optical disk", (0, 0, .196), 1.478, .05, optical(), .013, steps=192)
    for i, radius in enumerate((.46, .49, 1.35, 1.39, 1.408, 1.449, 1.488, 1.511)):
        ring("Pressed groove", (0, 0, .218), radius, .006 if i < 6 else .021, light if i < 6 else plastic)
    cylinder("Hub", (0, 0, .227), .427, .023, metal, .008)
    cylinder("Magnetic spindle", (0, 0, .242), .282, .024, light, .01)
    cylinder("Center hole", (0, 0, .26), .086, .018, grey, .007)
    ring("Center catch", (0, 0, .261), .125, .016, metal)
    box("Gloss shell", (0, 0, .302), (3.372, 3.183, .113), resin, .054)
    for x in (-1.48, 1.48):
        for y in (-1.38, 1.38):
            cylinder("Moulded socket", (x, y, .351), .101, .022, plastic, .005)
            cylinder("Screw head", (x, y, .366), .068, .017, metal, .007)
            for a in (.48, .48 + pi / 2):
                box("Screw drive", (x, y, .375), (.086, .016, .004), grey, .002, (0, 0, a))
    for i in range(11):
        y = -.49 + .099 * i
        box("Thumb grip", (-1.504, y, .364), (.21, .026, .022), resin, .01)
    box("Shutter channel", (.929, -.007, .364), (1.023, 3.12, .012), plastic, .005)
    box("Stamped shutter", (.95, 0, .396), (.753, 3.218, .064), metal, .031)
    box("Rolled edge", (.95, -1.592, .224), (.753, .052, .371), metal, .021)
    for x in (.624, 1.273):
        box("Shutter bead", (x, 0, .428), (.012, 3.14, .006), light, .003)
    for i in range(4):
        box("Release", (.95, .99 + i * .091, .427), (.324, .035, .016), grey, .008)
    label(number, (.927, -.835, .431), .429, grey)
    label("MIN", (.95, -1.107, .431), .105, grey, spacing=1.52)
    box("Writing label", (-.51, -1.105, .367), (1.676, .541, .012), foil, .006)
    box("Stripe", (-.51, -.878, .375), (1.662, .071, .006), plastic)
    label("STEREO", (-1.064, -1.012, .378), .097, grey, spacing=1.19)
    box("Underline", (-.52, -1.262, .378), (1.482, .014, .002), grey)
    for i in range(5):
        box("Track", (.013 + i * .049, -1.016, .378), (.027, .095, .002), plastic)
    assembly = bpy.data.objects.new("Cartridge", None)
    others = set(bpy.context.scene.objects) - start
    bpy.context.collection.objects.link(assembly)
    for part in others:
        part.parent = assembly
    assembly.location = position
    assembly.rotation_euler.z = angle


def minidisc():
    ambient("ffeac7", .46)
    camera((1.1, -7.7, 11), (0, .02, .38), 8.69, aperture=.42, focus=(0, -.08, .64), roll=-.106)
    base = finish(material("White lacquer", "e3ddd6", .09, .3), 39, .052, .0028)
    box("Worktop", (0, 0, -.11), (32, 24, .205), base)
    disc("ff983d", "f3550c", "74", (0, .05, 0), -.13)
    disc("ff629b", "be153d", "80", (-3.96, .68, 0), -.13)
    disc("ffc62c", "f88308", "60", (3.92, -.42, 0), -.13)
    softbox("High strip", (-1.62, 2.6, 5), (0, 0, .26), 7., 1.45, 255, "fff1df", -.63)
    softbox("Main diffuser", (-4.3, -4.9, 4.1), (0, 0, .26), 4.7, 4.1, 249, "fff7ee")
    softbox("Window", (4.6, 1.3, 2.), (0, 0, .24), .68, 5., 194, "fff1d8")
    softbox("Return", (2.86, 3.2, 5.6), (1, 0, .3), 3.57, .35, 113, "e3f7ff", .42)
    highlights()
