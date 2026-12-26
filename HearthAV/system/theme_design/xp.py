# SPDX-License-Identifier: GPL-2.0-only
"""Luna XP. A spring meadow, rolling ridges and cumulus over a blue afternoon sky."""
from math import cos, exp, sin
from random import Random

import bpy

from studio import aim, ambient, box, finish, linear, material, mesh, palette, sphere


def height(x, y):
    """Height of the pasture above the camera. Let the two ridges cross off-centre."""
    crest = 35 - 3 * sin(.10 * x) + .18 * x
    ridge = 2.4 + 4.68 * exp(-((x + 10) / 16) ** 2) - .035 * x
    slope = -2.82 + ridge * exp(-((y - crest) / 16.7) ** 2)
    shoulder = 4.1 * exp(-((x - 24) / 11) ** 2 - ((y - 23) / 18) ** 2)
    return slope + shoulder + .11 * cos(.25 * y - .11 * x) + .045 * sin(.6 * x + .18 * y)


def terrain(name, surface, start, end, elevation, steps=160):
    verts, quads = [], []
    for j in range(steps + 1):
        y = start + (end - start) * j / steps
        for i in range(steps + 1):
            x = (1.46 * i / steps - .73) * y
            if i and j:
                k = len(verts)
                quads.append((k - steps - 2, k - steps - 1, k, k - 1))
            verts.append((x, y, elevation(x, y)))
    mesh(name, verts, quads, surface)


def pasture():
    """A short grass canopy. Vary the lean within a tuft and the direction of the wind."""
    rng = Random(1289)
    for name, color, count in (("Grass", "518a08", 14800), ("Clover", "719e13", 10000),
                               ("New growth", "b1c124", 2200), ("Straw", "e7cb54", 190)):
        points, faces = [], []
        for _ in range(count):
            y = rng.uniform(9.4, 26.)
            x = rng.uniform(-.64 * y, .64 * y)
            z = height(x, y)
            wind = .015 * (sin(y * 2 + .6 * x) + .5 * cos(x * 4.4)) + .013
            for _ in range(rng.randrange(2, 5)):
                base = x + rng.uniform(-.043, .043)
                h = rng.uniform(.021, .078)
                w = rng.uniform(.003, .009)
                lean = wind + rng.uniform(-.043, .035)
                k = len(points)
                points.extend(((base-w, y, z-.014), (base+w, y, z-.014),
                               (base+lean, y+rng.uniform(-.08, .095), z+h)))
                faces.append((k, k+1, k+2))
        blade = material(name, color, rough=.96, emission=color, strength=.23)
        mesh(name, points, faces, blade, smooth=False)


def field():
    """Combine fine sward texture with broader streaks of light and the two distant ridges."""
    lawn = material("Spring grass", "80bd18", rough=.8)
    finish(lawn, 19, .38, .018, (1., .6, 1.5), colors=("316718", "9bcc22"))
    tree = lawn.node_tree
    shader = tree.nodes["Principled BSDF"]
    fine = tree.nodes["ColorRamp"]
    patch = tree.nodes.new('ShaderNodeTexNoise')
    patch.inputs['Scale'].default_value = .067
    patch.inputs['Detail'].default_value = 5.
    patch.inputs["Roughness"].default_value = .58
    stretch = tree.nodes.new("ShaderNodeVectorMath")
    stretch.operation = 'MULTIPLY'
    stretch.inputs[1].default_value = (.38, 1.36, .74)
    tree.links.new(tree.nodes["Texture Coordinate"].outputs["Object"], stretch.inputs[0])
    tree.links.new(stretch.outputs[0], patch.inputs["Vector"])
    tinted = tree.nodes.new('ShaderNodeValToRGB')
    for i, (at, color) in enumerate(((.403, '0a421f'), (.59, 'd4fb55'))):
        stop = tinted.color_ramp.elements[i]
        stop.position = at
        stop.color = (*linear(color), 1)
    tree.links.new(patch.outputs[0], tinted.inputs[0])
    mix = tree.nodes.new("ShaderNodeMixRGB")
    mix.blend_type = 'MULTIPLY'
    mix.inputs[0].default_value = .83
    tree.links.new(fine.outputs[0], mix.inputs[1])
    tree.links.new(tinted.outputs[0], mix.inputs[2])
    tree.links.new(mix.outputs[0], shader.inputs['Base Color'])
    terrain("High meadow", lawn, 6, 67, height, 238)
    pasture()
    woods = material("Valley", "35714c", rough=.85, emission="4578b0", strength=.27)
    finish(woods, 1.3, .33, .22, colors=("11483e", "4b853f"))
    terrain("Foot of the valley", woods, 50, 100, lambda x, y: (
        2.5 + .87 * sin(.087 * x - .7) + .17 * cos(.83 * x) + .077 * sin(3.2 * x) - .017 * (y - 72) ** 2))
    distant = material("Blue hills", "43678b", rough=.84, emission="6f9cbf", strength=.45)
    terrain("Distant hills", distant, 88, 132, lambda x, y: (
        6.7 + .94 * sin(x * .1) + .39 * cos(.29 * x) + .125 * sin(2 * x) - .03 * (y - 106)**2))


def cloud_material():
    """Modulate density in a volume by world-space turbulence and distance to the edge."""
    cloud = bpy.data.materials.new("Fair weather")
    cloud.use_nodes = True
    tree = cloud.node_tree
    nodes = tree.nodes
    nodes.clear()
    output = nodes.new("ShaderNodeOutputMaterial")

    def scalar(op, a, b):
        node = nodes.new("ShaderNodeMath")
        node.operation = op
        tree.links.new(a, node.inputs[0])
        if isinstance(b, float):
            node.inputs[1].default_value = b
        else:
            tree.links.new(b, node.inputs[1])
        return node.outputs[0]

    coord = nodes.new("ShaderNodeTexCoord")
    d = nodes.new("ShaderNodeVectorMath")
    d.operation = 'DISTANCE'
    d.inputs[1].default_value = (.5, .5, .5)
    tree.links.new(coord.outputs['Generated'], d.inputs[0])
    noise = nodes.new("ShaderNodeTexNoise")
    tree.links.new(nodes.new("ShaderNodeNewGeometry").outputs['Position'], noise.inputs[0])
    noise.inputs['Scale'].default_value = .28
    noise.inputs['Detail'].default_value = 6.
    noise.inputs['Distortion'].default_value = .51
    noise.inputs['Roughness'].default_value = .684
    distance = scalar("MULTIPLY", d.outputs["Value"], 1.52)
    eddies = scalar("SUBTRACT", scalar("MULTIPLY", noise.outputs['Fac'], 2.04), .55)
    density = scalar("SUBTRACT", eddies, distance)
    density = scalar("MULTIPLY", scalar("MAXIMUM", density, 0.), 8.4)
    mist = nodes.new("ShaderNodeVolumeScatter")
    mist.inputs['Color'].default_value = (1., 1., 1., 1.)
    mist.inputs['Anisotropy'].default_value = .09
    tree.links.new(density, mist.inputs["Density"])
    edge_light = nodes.new('ShaderNodeEmission')
    edge_light.inputs["Color"].default_value = (*linear("b4d4ff"), 1)
    tree.links.new(scalar('MULTIPLY', density, .084), edge_light.inputs["Strength"])
    combined = nodes.new("ShaderNodeAddShader")
    tree.links.new(mist.outputs[0], combined.inputs[0])
    tree.links.new(edge_light.outputs[0], combined.inputs[1])
    tree.links.new(combined.outputs[0], output.inputs['Volume'])
    return cloud


def clouds():
    mat = cloud_material()
    rng = Random(40217)
    # Each tuple places a billow in metres. Mix rising towers, thin wind-torn
    # skirts, faint high wisps and distant rows near the horizon.
    groups = {
        "Windward": ((-62, 94, 24, 10, 8), (-47, 95, 25, 14, 6), (-54, 96, 30, 8, 9),
                     (-37, 92, 23, 8, 5), (-26, 92, 20, 8.5, 1.34), (-43, 94, 20, 18, 1.65)),
        "Cirrus": ((-12.3, 86, 29.6, 11.5, .35), (-18, 84, 28.5, 9, .32), (21, 105, 35.9, 11, .54)),
        "Valley": ((-1, 110, 15.7, 5, 1.2), (-7.5, 112, 17.5, 4.5, 3.8),
                   (-5, 112, 17.1, 6.2, 2.1), (-13, 112, 15.8, 7, 1.18), (8, 112, 15.1, 7, .77)),
        "Sunlit": ((27, 92, 19.4, 14, 4.2), (21, 94, 22.5, 10, 6), (28, 92, 23, 8, 6),
                   (32, 91, 26, 8.1, 5.7), (30.5, 92, 26.8, 4.6, 4.7), (39, 94, 23, 9, 5),
                   (43, 92, 20, 8, 4), (11.5, 93, 19.5, 5.1, 2), (8, 93, 18, 7, 1.8),
                   (26, 93, 16.9, 15, 1.53), (52, 94, 16.98, 11.8, .84)),
        "Leeward": ((62, 105, 37, 12, 5.3), (59, 105, 33.5, 9, 1.5)),
    }
    for name, bank in groups.items():
        for x, y, z, r, h in bank:
            p = (x, y + rng.uniform(-1.5, 1.5), z)
            obj = sphere(name, p, 1, mat, (r, .62 * r, h), segments=24)
            obj.rotation_euler.y = rng.uniform(-.14, .01) if name == "Cirrus" else rng.uniform(-.06, .06)
    for _ in range(21):
        x, y = rng.uniform(-46, 77), rng.uniform(120, 151)
        r = rng.uniform(3.8, 12.4)
        p = (x, y, .087 * y + rng.uniform(-1.5, 1.75))
        sphere("Horizon", p, 1, mat, (r, r * .4, rng.uniform(.56, 1.93)), segments=18)


def meadow():
    scene = bpy.context.scene
    data = bpy.data.cameras.new("Wide landscape")
    data.lens = 28.8
    data.clip_end = 350
    scene.camera = bpy.data.objects.new("Camera", data)
    bpy.context.collection.objects.link(scene.camera)
    aim(scene.camera, (0, 0, 0), (0, 100, 9.2))
    ambient("94bafa", .62)
    sun = bpy.data.lights.new("Afternoon sun", 'SUN')
    sun.energy = 5.13
    sun.color = linear("fff9ec")
    sun.angle = .038
    light = bpy.data.objects.new("Afternoon sun", sun)
    bpy.context.collection.objects.link(light)
    aim(light, (-54, -21, 54), (0, 0, 0))
    sky = palette("Blue afternoon", ((0., "fff9ed"), (.432, "d6ecff"), (.498, "91cdff"),
                                      (.635, "1d8ae4"), (.79, "0950b9"), (1., "0a2b7b")), axis="Z")
    backdrop = box("Sky", (0, 185, 16), (320, .1, 140), sky, rot=(0, .017, 0))
    backdrop.visible_diffuse = False
    backdrop.visible_volume_scatter = False
    field()
    clouds()
    scene.cycles.max_bounces = 5
    scene.cycles.volume_bounces = 3
    scene.cycles.volume_step_rate = 1.6
    scene.cycles.volume_max_steps = 160
