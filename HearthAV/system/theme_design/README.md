# Desktop stills

The six scenes are hand-written Blender Python. Each scene starts empty.
[Studio helpers](studio.py) construct meshes, materials, procedural texture
nodes, lenses, softboxes and compositor nodes. The only brand motif is
HearthAV's own shield. No downloaded models, photographs, image textures,
environment maps, stock logos or generative services are involved.

| Look | Subject and material | Source |
| --- | --- | --- |
| Hearth Classic | Cast metal with an enamel flame on a dark copper chassis | [classic.py](classic.py) |
| Frutiger Aero | Refracting droplets on a ribbed grass blade, pool reflections and optical defocus | [aero.py](aero.py) |
| TikTok Y2K | Twisted elliptical section around a trefoil, rhodium, neon tubes and a violet sweep | [y2k.py](y2k.py) |
| Desktop 98 | Sculpted keys with printed legends, a teal Home key and a raking key light | [desk98.py](desk98.py) |
| Tangerine | Three translucent MiniDisc cases, shutters and optically tinted discs | [tangerine.py](tangerine.py) |
| Midnight Hi-Fi | Machined aluminium dial, engraved black faceplate and illuminated meter | [hifi.py](hifi.py) |

## Rebuild from the repository root

Use a separate directory to inspect frames before updating the shipping JPEGs.
The reference environment is Blender 3.0.1, CPU Cycles, Standard display
transform and seed 29. Production width is 1,600 pixels, height 640 and JPEG
quality 96. Aero uses up to 768 samples for the transmission paths. The other
scenes use up to 256. Denoising is off. Compositor operations run on the
whole frame. Expect small pixel differences across Cycles builds, color
configurations and hardware.

```sh
out=$(mktemp -d)
blender -b -noaudio --factory-startup --disable-autoexec --python-exit-code 1 \
  -P HearthAV/system/theme_design/render.py -- --output "$out" \
  classic aero y2k desk98 tangerine hifi
```

Use `--blend` after the separator to save editable scenes alongside the stills.
Use `--blend-only` to export the six compressed project files without rendering.
Open a project in Blender and use F12 to see the lighting, refraction, textures
and depth of field. The initial solid view approximates the base material colors.
Render paths in these files are relative to the project folder.
For a fast, noisy composition check, specify `--width 640 --samples 8` before
the scene names. Full resolution can take time. The Aero and Tangerine
masters were rendered in 32 horizontal strips, then joined in scene-linear
light. To resume a partial render, start at the first missing number.
Use a fresh output directory after changes to geometry, lighting or sampling.

```sh
for part in $(seq 1 32) join
do
  blender -b -noaudio --factory-startup --disable-autoexec --python-exit-code 1 \
    -P HearthAV/system/theme_design/render.py -- --part "$part" --output "$out" aero || break
done
```

Only `system/scene-*.jpg` travels with the desktop. GTK reads the selected
image and loads small thumbnails when the gallery opens. No Blender components
run at startup. The [catalogue](../../src/desktop_ui/desktop_themes.py) holds
the companion colors. The [panel](../../src/desktop_ui/desktop_appearance.py)
bounds decoded dimensions and only accepts the built-in scene names.
See [desktop tests](../../tests/desktop_ui/appearance_review.py) for the
actual window checks and [sound sources](../sound_design/README.md) for the
paired banks.
