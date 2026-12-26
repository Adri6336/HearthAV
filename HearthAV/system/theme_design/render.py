# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the stills with Blender 3.0 Cycles. The desktop loads only JPEGs."""
import argparse
from array import array
from pathlib import Path
import sys

import bpy

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SCENES = ("classic", "aero", "neon", "desk98", "tangerine", "hifi", "xp")
PARTS = 32


def arrange(tree):
    """Leave the shader and compositor graphs readable in the editable files."""
    if not tree:
        return
    depth = {}

    def visit(node, col):
        if depth.get(node, -1) >= col:
            return
        depth[node] = col
        for socket in node.inputs:
            for link in socket.links:
                visit(link.from_node, col + 1)

    for node in tree.nodes:
        if not node.outputs:
            visit(node, 0)
    rows = {}
    for node in tree.nodes:
        col = depth.get(node, 0)
        node.location = 480 - 340 * col, rows.get(col, 300)
        rows[col] = node.location.y - (970 if node.type == 'BSDF_PRINCIPLED' else 540)
        node.select = False


def save_editable(scene, name, folder):
    """Show the camera framing at open and keep render destinations relative to the file."""
    for mat in bpy.data.materials:
        if mat.use_nodes:
            arrange(mat.node_tree)
    arrange(scene.node_tree)
    for screen in bpy.data.screens:
        for area in screen.areas:
            if area.type == 'VIEW_3D':
                space = area.spaces.active
                space.region_3d.view_perspective = 'CAMERA'
                space.overlay.show_overlays = False
                space.shading.color_type = 'MATERIAL'
    original = scene.render.filepath
    scene.render.filepath = f"//renders/scene-{name}.jpg"
    bpy.ops.wm.save_as_mainfile(filepath=str(folder / f"{name}.blend"), compress=True,
                               relative_remap=False, copy=True)
    scene.render.filepath = original


def split_exposure(scene, name, options):
    """Optional short jobs. Composite once after joining the linear, uncooked strips."""
    settings = scene.render
    width, height = settings.resolution_x, settings.resolution_y
    if height % PARTS:
        raise ValueError(f"The height must be a multiple of {PARTS} for strip rendering")
    folder = options.output / f"{name}-{width}-{scene.cycles.samples}-{PARTS}"
    folder.mkdir(exist_ok=True)
    if options.part != "join":
        settings.use_border = settings.use_crop_to_border = True
        settings.border_min_y = (int(options.part) - 1) / PARTS
        settings.border_max_y = int(options.part) / PARTS
        settings.use_compositing = False
        settings.image_settings.file_format = 'OPEN_EXR'
        settings.image_settings.color_depth = '32'
        settings.image_settings.color_mode = 'RGBA'
        settings.filepath = str(folder / f"{options.part}.exr")
        return

    frame = bpy.data.images.new("Joined raw exposure", width, height, float_buffer=True)
    pixels = array("f")
    for i in range(1, PARTS + 1):
        strip = bpy.data.images.load(str(folder / f"{i}.exr"))
        if tuple(strip.size) != (width, height // PARTS):
            raise ValueError("Unexpected strip dimensions")
        buf = array("f", [0]) * len(strip.pixels)
        strip.pixels.foreach_get(buf)
        pixels.extend(buf)
        bpy.data.images.remove(strip)
    frame.pixels.foreach_set(pixels)
    frame.update()
    # Glare must see the whole image. Keep the original scene's compositor graph.
    scene.use_nodes = True
    tree = scene.node_tree
    source = tree.nodes.new('CompositorNodeImage')
    source.image = frame
    for node in list(tree.nodes):
        if node.type == 'R_LAYERS':
            for link in list(node.outputs['Image'].links):
                tree.links.new(source.outputs['Image'], link.to_socket)
            tree.nodes.remove(node)


def shoot(name, options):
    bpy.ops.wm.read_factory_settings(use_empty=True)
    scene = bpy.context.scene
    scene.render.engine = 'CYCLES'
    scene.cycles.device = 'CPU'
    scene.cycles.samples = options.samples or {"aero": 768, "xp": 1024}.get(name, 256)
    scene.cycles.use_adaptive_sampling = True
    scene.cycles.adaptive_threshold = .007 if name == "aero" else .012
    scene.cycles.max_bounces = 10
    scene.cycles.transmission_bounces = 8
    scene.cycles.glossy_bounces = 5
    scene.cycles.caustics_reflective = False
    scene.cycles.caustics_refractive = False
    scene.cycles.sample_clamp_indirect = 7
    scene.cycles.use_denoising = False
    scene.cycles.seed = 29
    scene.render.resolution_percentage = 100
    scene.render.resolution_x = options.width
    scene.render.resolution_y = round(options.width * .4)
    scene.render.image_settings.file_format = "JPEG"
    scene.render.image_settings.quality = 96
    scene.render.image_settings.color_mode = 'RGB'
    scene.view_settings.view_transform = 'Standard'
    scene.render.filepath = str(options.output / f"scene-{name}.jpg")
    if name == "aero":
        from aero import garden
        garden()
    elif name == "y2k":
        from y2k import chrome
        chrome()
    elif name == "desk98":
        from desk98 import keyboard
        keyboard()
    elif name == "classic":
        from classic import hearth
        hearth()
    elif name == "tangerine":
        from tangerine import minidisc
        minidisc()
    elif name == "hifi":
        from hifi import receiver
        receiver()
    elif name == "xp":
        from xp import meadow
        meadow()
    if options.blend or options.blend_only:
        save_editable(scene, name, options.output)
    if options.blend_only:
        return
    if options.part:
        split_exposure(scene, name, options)
    bpy.ops.render.render(write_still=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--width", type=int, default=1600)
    parser.add_argument("--samples", type=int)
    parser.add_argument("--output", type=Path, default=HERE.parent)
    parser.add_argument("--blend", action="store_true")
    parser.add_argument("--blend-only", action="store_true", help="Export editable scenes without rendering")
    parser.add_argument("--part", choices=["join", *(str(i) for i in range(1, PARTS + 1))])
    parser.add_argument("scenes", nargs="+", choices=SCENES, type=lambda s: "neon" if s == "y2k" else s)
    args = parser.parse_args(sys.argv[sys.argv.index("--") + 1:])
    if args.blend_only and args.part:
        parser.error("Select either an editable export or a strip render")
    args.output = args.output.resolve()
    args.output.mkdir(exist_ok=True, parents=True)
    for key in args.scenes:
        # Keep existing output names for installers and saved artwork selections.
        shoot("y2k" if key == "neon" else key, args)
