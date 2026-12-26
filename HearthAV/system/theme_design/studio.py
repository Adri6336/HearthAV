# SPDX-License-Identifier: GPL-2.0-only
"""Shared camera, material, mesh and lighting helpers for the six hand-built Cycles stills."""
import math

import bpy
from mathutils import Vector

TAU = math.tau


def linear(code):
    """Convert a display swatch to scene-linear RGB for the authored materials."""
    if not isinstance(code, str):
        return tuple(code)
    rgb = [int(code[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    return tuple(v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4 for v in rgb)


def connect(shader, key, value, *aliases):
    pin = next((shader.inputs.get(k) for k in (key, *aliases) if k in shader.inputs), None)
    if pin is not None:
        pin.default_value = value


def material(name, color, metal=0., rough=.34, *, coat=0., transmission=0., ior=1.46,
             emission=None, strength=1., anisotropy=0.):
    mat = bpy.data.materials.new(name)
    mat.diffuse_color = (*linear(color), 1)
    mat.use_nodes = True
    shader = mat.node_tree.nodes.get("Principled BSDF")
    connect(shader, 'Base Color', (*linear(color), 1))
    connect(shader, 'Metallic', metal)
    connect(shader, 'Roughness', rough)
    connect(shader, 'IOR', ior)
    connect(shader, 'Transmission Weight', transmission, 'Transmission')
    connect(shader, 'Coat Weight', coat, 'Clearcoat')
    connect(shader, 'Coat Roughness', .065, 'Clearcoat Roughness')
    connect(shader, 'Anisotropic IOR Level', anisotropy, 'Anisotropic')
    if emission is not None:
        connect(shader, 'Emission Color', (*linear(emission), 1), 'Emission')
        connect(shader, 'Emission Strength', strength)
    return mat


def glow(name, color, power=1.):
    mat = bpy.data.materials.new(name)
    mat.diffuse_color = (*linear(color), 1)
    mat.use_nodes = True
    tree = mat.node_tree
    emitter = tree.nodes.new("ShaderNodeEmission")
    emitter.inputs["Color"].default_value = (*linear(color), 1)
    emitter.inputs["Strength"].default_value = power
    tree.links.new(emitter.outputs[0], tree.nodes["Material Output"].inputs[0])
    return mat


def finish(mat, scale, strength, distance, axes=(1, 1, 1), colors=None, coord="Object"):
    """Small-scale surface grain. Axis scaling also gives a machined brushing direction."""
    tree = mat.node_tree
    nodes = tree.nodes
    shader = nodes["Principled BSDF"]
    vector = nodes.new("ShaderNodeTexCoord")
    stretch = nodes.new("ShaderNodeVectorMath")
    stretch.operation = "MULTIPLY"
    stretch.inputs[1].default_value = axes
    tree.links.new(vector.outputs[coord], stretch.inputs[0])
    noise = nodes.new("ShaderNodeTexNoise")
    tree.links.new(stretch.outputs[0], noise.inputs[0])
    noise.inputs["Scale"].default_value = scale
    noise.inputs["Detail"].default_value = 2.3
    noise.inputs["Roughness"].default_value = .62
    relief = nodes.new("ShaderNodeBump")
    relief.inputs["Strength"].default_value = strength
    relief.inputs["Distance"].default_value = distance
    tree.links.new(noise.outputs["Fac"], relief.inputs["Height"])
    tree.links.new(relief.outputs[0], shader.inputs["Normal"])
    if colors:
        ramp = nodes.new("ShaderNodeValToRGB")
        for index, c in enumerate(colors):
            point = ramp.color_ramp.elements[index]
            point.position = (.24, .77)[index]
            point.color = (*linear(c), 1)
        tree.links.new(noise.outputs["Fac"], ramp.inputs[0])
        tree.links.new(ramp.outputs[0], shader.inputs["Base Color"])
    return mat


def shade(obj, mat, smooth=False, bevel=0):
    if mat:
        obj.data.materials.append(mat)
    if smooth:
        for face in obj.data.polygons:
            face.use_smooth = True
    if bevel:
        if hasattr(obj.data, "use_auto_smooth"):
            obj.data.use_auto_smooth = True
        mod = obj.modifiers.new("Rounded edge", 'BEVEL')
        mod.width = bevel
        mod.segments = 5
        mod.harden_normals = True
        mod.limit_method = "ANGLE"
        obj.modifiers.new("Weighted reflections", 'WEIGHTED_NORMAL')
    return obj


def mesh(name, vertices, faces, mat, smooth=True, bevel=0):
    data = bpy.data.meshes.new(name)
    data.from_pydata(vertices, [], faces)
    data.update()
    obj = bpy.data.objects.new(name, data)
    bpy.context.collection.objects.link(obj)
    return shade(obj, mat, smooth, bevel)


def box(name, p, size, mat, bevel=0, rot=(0, 0, 0)):
    sx, sy, sz = (x * .5 for x in size)
    vertices = [(x * sx, y * sy, z * sz) for z in (-1, 1)
                for x, y in ((-1, -1), (1, -1), (1, 1), (-1, 1))]
    faces = [(3, 2, 1, 0), (4, 5, 6, 7)] + [(i, (i + 1) % 4, 4 + (i + 1) % 4, i + 4) for i in range(4)]
    obj = mesh(name, vertices, faces, mat, False, bevel)
    obj.location, obj.rotation_euler = p, rot
    return obj


def sphere(name, p, radius, mat, scale=(1, 1, 1), segments=48):
    bpy.ops.mesh.primitive_uv_sphere_add(segments=segments, ring_count=segments // 2, radius=radius, location=p)
    obj = bpy.context.object
    obj.name = name
    obj.scale = scale
    return shade(obj, mat, True)


def cylinder(name, p, radius, depth, mat, bevel=0, rot=(0, 0, 0), steps=96):
    bpy.ops.mesh.primitive_cylinder_add(vertices=steps, radius=radius, depth=depth, location=p, rotation=rot)
    obj = bpy.context.object
    obj.name = name
    for face in obj.data.polygons:
        face.use_smooth = len(face.vertices) == 4
    return shade(obj, mat, False, bevel)


def ring(name, p, radius, wire, mat, rot=(0, 0, 0), steps=144):
    bpy.ops.mesh.primitive_torus_add(major_segments=steps, minor_segments=16, major_radius=radius,
                                    minor_radius=wire, location=p, rotation=rot)
    obj = bpy.context.object
    obj.name = name
    return shade(obj, mat, True)


def curve(name, points, radius, mat, *, loop=False, rounded=False):
    data = bpy.data.curves.new(name, "CURVE")
    data.dimensions = "3D"
    data.resolution_u = 12
    data.bevel_depth = radius
    data.bevel_resolution = 4
    data.use_fill_caps = True
    path = data.splines.new("BEZIER" if rounded else "POLY")
    path.use_cyclic_u = loop
    if rounded:
        path.bezier_points.add(len(points) - 1)
        for dot, p in zip(path.bezier_points, points):
            dot.co = p
            dot.handle_left_type = dot.handle_right_type = "AUTO"
    else:
        path.points.add(len(points) - 1)
        for dot, p in zip(path.points, points):
            dot.co = (*p, 1)
    data.materials.append(mat)
    obj = bpy.data.objects.new(name, data)
    bpy.context.collection.objects.link(obj)
    return obj


def label(text, p, height, mat, rot=(0, 0, 0), *, align="CENTER", spacing=1.):
    data = bpy.data.curves.new(text, 'FONT')
    data.body, data.size = text, height
    data.align_x, data.align_y = align, 'CENTER'
    data.space_character = spacing
    data.extrude = .0007
    data.materials.append(mat)
    obj = bpy.data.objects.new("Engraving", data)
    bpy.context.collection.objects.link(obj)
    obj.location, obj.rotation_euler = p, rot
    return obj


def aim(obj, pos, target):
    obj.location = pos
    obj.rotation_euler = (Vector(target) - Vector(pos)).to_track_quat('-Z', 'Y').to_euler()


def camera(pos, target, width, *, aperture=None, focus=None, roll=0):
    data = bpy.data.cameras.new("Lens")
    obj = bpy.data.objects.new("Camera", data)
    bpy.context.collection.objects.link(obj)
    aim(obj, pos, target)
    obj.rotation_euler.rotate_axis('Z', roll)
    distance = (Vector(target) - Vector(pos)).length
    data.lens = data.sensor_width * distance / width
    if aperture:
        data.dof.use_dof = True
        data.dof.aperture_fstop = aperture
        data.dof.focus_distance = (Vector(focus or target) - Vector(pos)).dot(
            (Vector(target) - Vector(pos)).normalized())
        data.dof.aperture_blades = 9
    bpy.context.scene.camera = obj
    return obj


def softbox(name, p, target, width, height, power, color="ffffff", spin=0):
    light = bpy.data.lights.new(name, 'AREA')
    light.shape = 'RECTANGLE'
    light.size, light.size_y = width, height
    light.energy, light.color = power, linear(color)
    obj = bpy.data.objects.new(name, light)
    bpy.context.collection.objects.link(obj)
    aim(obj, p, target)
    obj.rotation_euler.rotate_axis('Z', spin)
    return obj


def ambient(color, power=1.):
    world = bpy.data.worlds.new('Stage')
    bpy.context.scene.world = world
    world.use_nodes = True
    sky = world.node_tree.nodes["Background"]
    sky.inputs[0].default_value = (*linear(color), 1)
    sky.inputs[1].default_value = power


def bloom(threshold=1.35, strength=-.72, size=7):
    """Optical diffusion on only the most luminous highlights (Blender 3.x compositor)."""
    scene = bpy.context.scene
    scene.use_nodes = True
    tree = scene.node_tree
    tree.nodes.clear()
    render = tree.nodes.new('CompositorNodeRLayers')
    glare = tree.nodes.new('CompositorNodeGlare')
    glare.glare_type = 'FOG_GLOW'
    glare.quality = 'HIGH'
    glare.threshold, glare.size, glare.mix = threshold, size, strength
    output = tree.nodes.new('CompositorNodeComposite')
    tree.links.new(render.outputs['Image'], glare.inputs['Image'])
    tree.links.new(glare.outputs['Image'], output.inputs['Image'])


def palette(name, stops, axis="X", strength=1., coord="Generated"):
    """An emissive sweep for infinity coves and optical studio reflection cards."""
    mat = glow(name, "ffffff", strength)
    tree = mat.node_tree
    source = tree.nodes.new("ShaderNodeTexCoord")
    split = tree.nodes.new("ShaderNodeSeparateXYZ")
    ramp = tree.nodes.new("ShaderNodeValToRGB")
    ramp.color_ramp.interpolation = "EASE"
    entries = ramp.color_ramp.elements
    entries.remove(entries[1])
    for i, (at, tone) in enumerate(stops):
        entry = entries.new(at) if i else entries[0]
        entry.position = at
        entry.color = (*linear(tone), 1.)
    tree.links.new(source.outputs[coord], split.inputs[0])
    tree.links.new(split.outputs[axis], ramp.inputs[0])
    tree.links.new(ramp.outputs[0], tree.nodes["Emission"].inputs[0])
    return mat


def transmit_light(mat, tint):
    """Let direct light reach a surface through glass when shadow caustics are disabled."""
    tree = mat.node_tree
    beam = tree.nodes.new("ShaderNodeBsdfTransparent")
    beam.inputs[0].default_value = (*linear(tint), 1.)
    mix = tree.nodes.new("ShaderNodeMixShader")
    path = tree.nodes.new("ShaderNodeLightPath")
    tree.links.new(path.outputs["Is Shadow Ray"], mix.inputs[0])
    tree.links.new(tree.nodes["Principled BSDF"].outputs[0], mix.inputs[1])
    tree.links.new(beam.outputs[0], mix.inputs[2])
    tree.links.new(mix.outputs[0], tree.nodes["Material Output"].inputs[0])
    return mat
