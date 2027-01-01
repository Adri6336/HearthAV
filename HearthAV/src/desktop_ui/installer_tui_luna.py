# SPDX-License-Identifier: GPL-2.0-only
"""Pure Layer-1 Luna XP palette, WCAG contrast guard, cached Bliss meadow & media encoders."""
from __future__ import annotations

import base64
from collections import OrderedDict
import math
from types import MappingProxyType

LUNA_TOKENS: MappingProxyType[str, str] = MappingProxyType({
    # Core LUNA.colors from desktop_themes.py
    "paper": "#ece9d8", "ink": "#0f2042", "muted": "#344a70", "edge": "#003c74",
    "hover": "#dceaff", "focus": "#0a3c9e", "primary": "#1552b8", "on_primary": "#ffffff",
    "display": "#0a2661", "light": "#d1efff",
    # LUNA.colors.states (light)
    "safe_fg": "#205838", "safe_bg": "#edf6eb",
    "caution_fg": "#783b05", "caution_bg": "#fff2d9",
    "danger_fg": "#911931", "danger_bg": "#ffe8ec",
    # Glossy Luna titlebar & frame (_LUNA_BLUE + _luna())
    "title_top": "#1b65dc", "title_hi": "#3d95ff", "title_spec": "#8bc6ff",
    "title_mid": "#0046c7", "title_bot": "#0037a6", "title_edge": "#002e96",
    "title_shadow": "#002078", "title_fg": "#ffffff",
    "inactive_title_bg": "#3c599d", "inactive_title_fg": "#f2f6ff",
    "frame_border": "#0847c8", "frame_outer": "#062672",
    "caption_min_bg": "#1f5ec7", "caption_max_bg": "#1f5ec7",
    "caption_close_bg": "#9e2918", "caption_fg": "#ffffff",
    # Blue left task pane
    "side_top": "#e3ecfd", "side_bot": "#d6dff7",
    "side_cap_top": "#ffffff", "side_cap_bot": "#c6d3f7",
    "side_cap_fg": "#17469e", "side_cap_edge": "#a6bce8",
    "side_btn_fg": "#144299", "side_btn_edge": "#c2d2f2", "side_btn_hover": "#eef4ff",
    # Hover amber & active tab
    "hover_gold": "#ffb33f", "hover_gold_hi": "#ffde98",
    "tab_gold": "#ffab30", "tab_gold_hi": "#ffd277", "tab_paper": "#fffcf4", "tab_edge": "#46649a",
    # Action button roles
    "cta_top": "#2f8225", "cta_mid": "#1f6f16", "cta_bot": "#1b6113",
    "cta_hi": "#7cd855", "cta_spec": "#d8ffb0", "cta_edge": "#165912", "cta_fg": "#ffffff",
    "btn_top": "#ffffff", "btn_mid": "#ecebe3", "btn_bot": "#d8d4c8",
    "btn_edge": "#003c74", "btn_fg": "#0f2042",
    "warning_recovery_bg": "#1552b8", "warning_recovery_hi": "#56a1ff",
    "warning_recovery_edge": "#062672", "warning_recovery_fg": "#ffffff",
    "danger_btn_bg": "#992b20", "danger_btn_hi": "#b3382d",
    "danger_btn_edge": "#5d160f", "danger_btn_fg": "#ffffff",
    # Taskbar, bezel, progress, console, shadow & scrim
    "footer_top": "#245edb", "footer_mid": "#1b52c9", "footer_bot": "#1440a8",
    "footer_spec": "#a6ceff", "footer_edge": "#123991", "footer_fg": "#ffffff",
    "bezel_top": "#3882f0", "bezel_bot": "#0e3fa6", "bezel_spec": "#a6ceff",
    "progress_trough": "#fbfcf7", "progress_edge": "#5574a2",
    "progress_fill": "#338528", "progress_fill_hi": "#459223",
    "progress_gap": "#f1f5ed", "progress_border": "#145e19",
    "console_bg": "#0a2661", "console_fg": "#eef4ff", "console_muted": "#a8c7ff",
    "shadow": "#001646", "scrim": "#071738",
    # T1 royal-blue backdrop & xp.py Bliss meadow stops
    "backdrop_t1": "#506fd1", "backdrop_t1_mid": "#6887de", "backdrop_t1_hi": "#7ba2e7",
    "bliss_sky_0": "#0a2b7b", "bliss_sky_1": "#0950b9", "bliss_sky_2": "#1d8ae4",
    "bliss_sky_3": "#91cdff", "bliss_sky_4": "#d6ecff", "bliss_sky_5": "#fff9ed",
    "bliss_hill_shadow": "#518a08", "bliss_hill_mid": "#80bd18",
    "bliss_hill_hi": "#9bcc22", "bliss_hill_crest": "#d4fb55",
    "bliss_valley": "#35714c", "bliss_blue_hill": "#43678b",
})

_BAYER4 = ((0, 8, 2, 10), (12, 4, 14, 6), (3, 11, 1, 9), (15, 7, 13, 5))
_BLISS_CACHE_LIMIT = 16
_BLISS_CACHE: OrderedDict[tuple[int, int, int, bool], list[tuple[int, int]]] = OrderedDict()

_SRGB_LIN = tuple(
    (c / 255.0) / 12.92 if (c / 255.0) <= 0.04045 else (((c / 255.0) + 0.055) / 1.055) ** 2.4
    for c in range(256)
)

# 6-stop afternoon sky from HearthAV/system/theme_design/xp.py (zenith -> horizon).
_SKY_STOPS = (
    (0.00, 0x0A, 0x2B, 0x7B), (0.21, 0x09, 0x50, 0xB9), (0.365, 0x1D, 0x8A, 0xE4),
    (0.502, 0x91, 0xCD, 0xFF), (0.568, 0xD6, 0xEC, 0xFF), (1.00, 0xFF, 0xF9, 0xED),
)
# Normalized cumulus banks (cx, cy, rx, ry, puffs) ported from xp.py groups.
_CLOUD_BANKS = (
    (0.14, 0.25, 0.13, 0.085, 5), (0.23, 0.22, 0.08, 0.070, 3),
    (0.76, 0.28, 0.16, 0.105, 6), (0.64, 0.34, 0.09, 0.055, 3),
    (0.45, 0.39, 0.11, 0.042, 4),
)

_CONTRAST_PAIRS: tuple[tuple[str, str, str], ...] = (
    ("paper_ink", "ink", "paper"), ("paper_muted", "muted", "paper"),
    ("paper_focus", "focus", "paper"), ("title_active", "title_fg", "title_mid"),
    ("title_inactive", "inactive_title_fg", "inactive_title_bg"),
    ("caption_min", "caption_fg", "caption_min_bg"),
    ("caption_max", "caption_fg", "caption_max_bg"),
    ("caption_close", "caption_fg", "caption_close_bg"),
    ("side_caption", "side_cap_fg", "side_cap_bot"),
    ("side_button", "side_btn_fg", "side_bot"), ("cta_primary", "cta_fg", "cta_mid"),
    ("secondary_button", "btn_fg", "btn_bot"),
    ("warning_recovery", "warning_recovery_fg", "warning_recovery_bg"),
    ("danger_button", "danger_btn_fg", "danger_btn_bg"),
    ("danger_button_hi", "danger_btn_fg", "danger_btn_hi"),
    ("footer_bar", "footer_fg", "footer_mid"),
    ("footer_spec", "footer_spec", "footer_bot"),
    ("console_text", "console_fg", "console_bg"),
    ("console_muted", "console_muted", "console_bg"),
    ("safe_state", "safe_fg", "safe_bg"), ("caution_state", "caution_fg", "caution_bg"),
    ("danger_state", "danger_fg", "danger_bg"),
)


def hex_to_rgb(hex_str: str) -> int:
    """Parse `#rrggbb` or `#rgb` string into a packed 24-bit integer `0xRRGGBB`."""
    s = hex_str.strip().lstrip("#")
    if len(s) == 3:
        s = "".join(ch * 2 for ch in s)
    if len(s) != 6:
        raise ValueError(f"Invalid hex color: {hex_str!r}")
    return int(s, 16) & 0xFFFFFF


def rgb_tuple(rgb: int) -> tuple[int, int, int]:
    """Unpack 24-bit integer `0xRRGGBB` into `(r, g, b)` byte tuple."""
    return ((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF)


def pack_rgb(r: int, g: int, b: int) -> int:
    """Clamp and pack `(r, g, b)` channels into a 24-bit integer `0xRRGGBB`."""
    rc = 0 if r < 0 else (255 if r > 255 else r)
    gc = 0 if g < 0 else (255 if g > 255 else g)
    bc = 0 if b < 0 else (255 if b > 255 else b)
    return (rc << 16) | (gc << 8) | bc


# Precomputed packed terrain LUTs for sub-millisecond cold Bliss rendering at 120x36.
_BLUE_LUT = tuple(
    pack_rgb(int(0x6F + (0x43 - 0x6F) * (i / 15)), int(0x9C + (0x67 - 0x9C) * (i / 15)), int(0xBF + (0x8B - 0xBF) * (i / 15)))
    for i in range(16)
)
_VAL_LUT = tuple(
    pack_rgb(int(0x4B - 0x16 * (i / 15)), int(0x85 - 0x14 * (i / 15)), int(0x3F + 0x0D * (i / 15)))
    for i in range(16)
)


def _build_meadow_lut() -> tuple[tuple[tuple[int, ...], ...], ...]:
    tiers = []
    for s in range(8):
        sun = s / 7.0
        phases = []
        for j in range(4):
            jit = (j - 1) * 4
            ramp = []
            for d in range(32):
                df = d / 31.0
                if df < 0.18:
                    u = df / 0.18
                    cr = (212 * sun + 155 * (1.0 - sun)) * (1.0 - u) + 155 * u
                    cg = (251 * sun + 204 * (1.0 - sun)) * (1.0 - u) + 204 * u
                    cb = (85 * sun + 34 * (1.0 - sun)) * (1.0 - u) + 34 * u
                else:
                    u = (df - 0.18) / 0.82
                    cr, cg, cb = 155 - 74 * u, 204 - 66 * u, 34 - 26 * u
                ramp.append(pack_rgb(int(cr) + jit, int(cg) + jit, int(cb)))
            phases.append(tuple(ramp))
        tiers.append(tuple(phases))
    return tuple(tiers)


_MEADOW_LUT = _build_meadow_lut()


def _rel_luminance(rgb: int) -> float:
    return (
        0.2126 * _SRGB_LIN[(rgb >> 16) & 0xFF]
        + 0.7152 * _SRGB_LIN[(rgb >> 8) & 0xFF]
        + 0.0722 * _SRGB_LIN[rgb & 0xFF]
    )


def wcag_contrast_ratio(rgb_a: int, rgb_b: int) -> float:
    """Compute exact W3C WCAG 2.x contrast ratio (`1.0 .. 21.0`) between two RGB colors."""
    la, lb = _rel_luminance(rgb_a), _rel_luminance(rgb_b)
    if la < lb:
        la, lb = lb, la
    return (la + 0.05) / (lb + 0.05)


def verify_luna_contrast(min_ratio: float = 5.05) -> list[tuple[str, float, bool]]:
    """Verify every Luna XP ink/surface pair against `min_ratio` (default `5.05:1`)."""
    return [
        (name, ratio := wcag_contrast_ratio(hex_to_rgb(LUNA_TOKENS[fg]), hex_to_rgb(LUNA_TOKENS[bg])), ratio >= min_ratio)
        for name, fg, bg in _CONTRAST_PAIRS
    ]


def button_palette(role: str) -> dict[str, int]:
    """Return packed RGB button palette; Luna green is strictly limited to `primary_cta`."""
    norm = role.strip().lower()
    if norm == "primary_cta":
        keys = ("cta_mid", "cta_top", "cta_bot", "cta_spec", "cta_edge", "cta_fg")
    elif norm == "warning_recovery":
        keys = ("warning_recovery_bg", "warning_recovery_hi", "title_bot", "title_spec", "warning_recovery_edge", "warning_recovery_fg")
    elif norm in ("uninstall", "purge", "danger"):
        keys = ("danger_btn_bg", "danger_btn_hi", "danger_btn_edge", "danger_bg", "danger_btn_edge", "danger_btn_fg")
    else:
        keys = ("btn_mid", "btn_top", "btn_bot", "btn_top", "btn_edge", "btn_fg")
    names = ("bg", "hi", "bot", "spec", "edge", "fg")
    return {name: hex_to_rgb(LUNA_TOKENS[tok]) for name, tok in zip(names, keys)}


def blend_src_over(fg_rgb: int, bg_rgb: int, alpha: float) -> int:
    """Fast integer Porter-Duff SrcOver blend of `fg_rgb` over `bg_rgb`."""
    if alpha <= 0.0:
        return bg_rgb & 0xFFFFFF
    if alpha >= 1.0:
        return fg_rgb & 0xFFFFFF
    a = int(alpha * 256.0 + 0.5)
    ia = 256 - a
    r = ((((fg_rgb >> 16) & 0xFF) * a) + (((bg_rgb >> 16) & 0xFF) * ia)) >> 8
    g = ((((fg_rgb >> 8) & 0xFF) * a) + (((bg_rgb >> 8) & 0xFF) * ia)) >> 8
    b = (((fg_rgb & 0xFF) * a) + ((bg_rgb & 0xFF) * ia)) >> 8
    return (r << 16) | (g << 8) | b


def bayer4_dither_rgb(rgb: int, x: int, y: int, spread: int = 18) -> int:
    """Apply deterministic 4x4 Bayer ordered dithering offset centered at zero."""
    delta = ((_BAYER4[y & 3][x & 3] - 7) * spread) >> 4
    return pack_rgb(((rgb >> 16) & 0xFF) + delta, ((rgb >> 8) & 0xFF) + delta, (rgb & 0xFF) + delta)


def clear_bliss_cache() -> None:
    """Clear the cached Bliss meadow canvases."""
    _BLISS_CACHE.clear()


def _stamp_clouds(rows_buf: list[list[int]], c: int, h2: int, seed: int) -> None:
    """Stamp soft sunlit cumulus banks via fast horizontal span slice-fills."""
    st = seed & 0xFFFFFFFF
    sqrt = math.sqrt
    for bx, by, brx, bry, count in _CLOUD_BANKS:
        for _ in range(count):
            st = (st * 1664525 + 1013904223) & 0xFFFFFFFF
            ox = ((st >> 16) / 65535.0 - 0.5) * brx * 1.45
            st = (st * 1664525 + 1013904223) & 0xFFFFFFFF
            oy = ((st >> 16) / 65535.0 - 0.5) * bry * 0.90
            st = (st * 1664525 + 1013904223) & 0xFFFFFFFF
            sc = 0.52 + ((st >> 16) / 65535.0) * 0.55
            cx, cy = int((bx + ox) * c), int((by + oy) * h2)
            rx = max(2, int(brx * sc * c * 0.62))
            ry = max(1, int(bry * sc * h2 * 0.78))
            y0, y1 = max(0, cy - ry), min(h2, cy + ry + 1)
            for y in range(y0, y1):
                dy = (y - cy) / ry
                rem = 1.0 - dy * dy
                if rem <= 0.0:
                    continue
                span = int(rx * sqrt(rem))
                if span <= 0:
                    continue
                x0 = 0 if cx - span < 0 else cx - span
                x1 = c if cx + span + 1 > c else cx + span + 1
                if dy < 0.15:
                    col = 0xFFFDF7
                else:
                    sh = 1.0 if dy > 1.02 else (dy - 0.15) * 1.15
                    col = (int(248 - sh * 68) << 16) | (int(250 - sh * 38) << 8) | int(255 - sh * 5)
                rows_buf[y][x0:x1] = [col] * (x1 - x0)


def render_bliss_canvas(
    cols: int,
    rows: int,
    *,
    seed: int = 40217,
    dither_256: bool = False,
) -> list[tuple[int, int]]:
    """Render cached flat row-major `(top_rgb, bot_rgb)` Bliss meadow canvas (`rows * cols`)."""
    c, r = max(0, min(512, int(cols))), max(0, min(256, int(rows)))
    if c == 0 or r == 0:
        return []
    key = (c, r, int(seed), bool(dither_256))
    hit = _BLISS_CACHE.get(key)
    if hit is not None:
        _BLISS_CACHE.move_to_end(key)
        return hit

    h2 = r * 2
    inv_h2 = 1.0 / max(1, h2 - 1)
    stops = _SKY_STOPS
    rows_buf: list[list[int]] = []
    for py in range(h2):
        t = py * inv_h2
        col = 0xFFF9ED
        for i in range(1, 6):
            t1, r1, g1, b1 = stops[i]
            if t <= t1:
                t0, r0, g0, b0 = stops[i - 1]
                u = (t - t0) / (t1 - t0)
                col = (int(r0 + (r1 - r0) * u) << 16) | (int(g0 + (g1 - g0) * u) << 8) | int(b0 + (b1 - b0) * u)
                break
        rows_buf.append([col] * c)

    _stamp_clouds(rows_buf, c, h2, int(seed))

    sin, cos, exp = math.sin, math.cos, math.exp
    inv_c = 1.0 / max(1, c - 1)
    blut, vlut, mlut = _BLUE_LUT, _VAL_LUT, _MEADOW_LUT
    seed_j = int(seed) & 3
    for x in range(c):
        nx = x * inv_c
        yb = int((0.565 - 0.042 * sin(nx * 5.2 + 0.4) - 0.018 * cos(nx * 11.4)) * h2)
        yv = int((0.625 - 0.052 * sin(nx * 4.4 - 0.7) - 0.016 * cos(nx * 9.8)) * h2)
        yh = int((0.705 - 0.145 * exp(-((nx - 0.28) / 0.26) ** 2) - 0.095 * exp(-((nx - 0.82) / 0.24) ** 2) - 0.018 * sin(nx * 6.0)) * h2)
        if yb < 0:
            yb = 0
        if yv < yb:
            yv = yb
        if yh < yv:
            yh = yv
        if yv > h2:
            yv = h2
        if yh > h2:
            yh = h2
        if yv > yb:
            for y in range(yb, yv):
                di = y - yb
                rows_buf[y][x] = blut[15 if di > 15 else di]
        if yh > yv:
            for y in range(yv, yh):
                di = (y - yv) << 1
                rows_buf[y][x] = vlut[15 if di > 15 else di]
        if h2 > yh:
            s = 0.72 - 0.45 * nx + 0.38 * exp(-((nx - 0.30) / 0.22) ** 2)
            phase = mlut[0 if s < 0.0 else (7 if s > 1.0 else int(s * 7.0 + 0.5))][((x * 5) + seed_j) & 3]
            step = (31 << 8) // (h2 - yh)
            acc = 0
            for y in range(yh, h2):
                rows_buf[y][x] = phase[acc >> 8]
                acc += step

    if dither_256:
        for y in range(h2):
            row, b_row = rows_buf[y], _BAYER4[y & 3]
            for x in range(c):
                px = row[x]
                d = ((b_row[x & 3] - 7) * 18) >> 4
                row[x] = pack_rgb(((px >> 16) & 0xFF) + d, ((px >> 8) & 0xFF) + d, (px & 0xFF) + d)

    canvas = [pair for y in range(0, h2, 2) for pair in zip(rows_buf[y], rows_buf[y + 1])]
    _BLISS_CACHE[key] = canvas
    while len(_BLISS_CACHE) > _BLISS_CACHE_LIMIT:
        _BLISS_CACHE.popitem(last=False)
    return canvas


def _sample_shield_px(nx: float, ny: float, bg_rgb: int) -> int:
    """Supersampled HearthAV shield medallion matching HearthAV/system/hearthav.svg."""
    ay = abs(nx)
    if ny < 0.04 or ny > 0.96:
        return bg_rgb
    if ny < 0.16:
        hw = 0.06 + (ny - 0.04) / 0.12 * 0.80
    elif ny < 0.44:
        hw = 0.86
    else:
        t = (ny - 0.44) / 0.52
        hw = 0.86 * (1.0 - t * t)
    if ay > hw:
        return bg_rgb
    if ny < 0.13 or ny > 0.89 or ay > hw - 0.11:
        if ny < 0.28:
            return 0xFFFBFA
        if ny < 0.52:
            return 0x958E9C
        if ny < 0.68:
            return 0x444055
        return 0x9793A4 if ny < 0.86 else 0xC7BFCC

    coal = (
        blend_src_over(0x61394A, 0x24142A, 1.0 - (ny - 0.13) / 0.32)
        if ny < 0.45 else blend_src_over(0x56172A, 0x24142A, max(0.0, (ny - 0.62) / 0.30))
    )
    if ny < 0.48 - nx * 0.10:
        coal = blend_src_over(0xFFFFFF, coal, 0.14)
    if 0.24 <= ny <= 0.80:
        fy = (ny - 0.24) / 0.56
        flame_hw = 0.46 * math.sin(math.pi * min(1.0, fy ** 0.82))
        fx = abs(nx - 0.06 * math.sin(fy * 6.0))
        if fx <= flame_hw:
            if fy > 0.56 and fx <= flame_hw * 0.38:
                return 0xFFFDE3
            if fy > 0.42 and fx <= flame_hw * 0.62:
                return 0xFFEC95
            if fy < 0.34:
                return 0xFFEB92
            if fy < 0.62:
                return 0xFFAD37
            return 0xFF3B0B if fy < 0.86 else 0xC40824
    return coal


def render_shield_medallion(
    w_cols: int,
    h_rows: int,
    bg_rgb: int,
    tier: str = "truecolor",
) -> list[list[tuple[str, int, int]]]:
    """Render supersampled HearthAV shield medallion as half-block `(glyph, fg, bg)` grid."""
    w, h = max(1, int(w_cols)), max(1, int(h_rows))
    h2, ascii_only = h * 2, tier in ("mono", "none")
    flame_colors = (0xFFFDE3, 0xFFEC95, 0xFFEB92, 0xFFAD37, 0xFF3B0B, 0xC40824)
    grid: list[list[tuple[str, int, int]]] = []
    for row in range(h):
        ny_top, ny_bot = (row * 2 + 0.5) / h2, (row * 2 + 1.5) / h2
        line: list[tuple[str, int, int]] = []
        for col in range(w):
            nx = ((col + 0.5) / w) * 2.0 - 1.0
            top, bot = _sample_shield_px(nx, ny_top, bg_rgb), _sample_shield_px(nx, ny_bot, bg_rgb)
            if ascii_only:
                ch = " " if (top == bg_rgb and bot == bg_rgb) else ("*" if top in flame_colors else "#")
                line.append((ch, top, bg_rgb))
            elif top == bot:
                line.append((" ", top, top))
            else:
                line.append(("▀", top, bot))
        grid.append(line)
    return grid


def encode_kitty_image(
    rgb_bytes: bytes,
    w_px: int,
    h_px: int,
    *,
    image_id: int = 31,
    z_index: int = -1,
) -> bytes:
    """Encode raw 24-bit RGB bytes into chunked Kitty Graphics Protocol APC sequence."""
    w, h = max(1, int(w_px)), max(1, int(h_px))
    if len(rgb_bytes) != w * h * 3:
        raise ValueError(f"Expected {w * h * 3} RGB bytes, got {len(rgb_bytes)}")
    b64, out = base64.b64encode(rgb_bytes), bytearray()
    for off in range(0, len(b64), 4096):
        chunk = b64[off:off + 4096]
        more = 1 if (off + 4096) < len(b64) else 0
        hdr = f"\x1b_Ga=T,f=24,s={w},v={h},i={int(image_id)},z={int(z_index)},q=2,m={more};" if off == 0 else f"\x1b_Gm={more};"
        out.extend(hdr.encode("ascii"))
        out.extend(chunk)
        out.extend(b"\x1b\\")
    return bytes(out)


_MAX_SIXEL_DIM = 1024


def encode_sixel_image(
    rgb_bytes: bytes,
    w_px: int,
    h_px: int,
    *,
    max_colors: int = 16,
) -> bytes:
    """Encode raw 24-bit RGB bytes into a bounded DCS Sixel sequence (`max_colors` 2..64)."""
    raw_w, raw_h = int(w_px), int(h_px)
    if raw_w <= 0 or raw_h <= 0:
        raise ValueError(f"Sixel dimensions must be positive, got {raw_w}x{raw_h}")
    if raw_w > _MAX_SIXEL_DIM or raw_h > _MAX_SIXEL_DIM:
        raise ValueError(f"Sixel dimensions {raw_w}x{raw_h} exceed max {_MAX_SIXEL_DIM}x{_MAX_SIXEL_DIM}")
    w, h = raw_w, raw_h
    if len(rgb_bytes) != w * h * 3:
        raise ValueError(f"Expected {w * h * 3} RGB bytes, got {len(rgb_bytes)}")
    limit, mv = max(2, min(64, int(max_colors))), memoryview(rgb_bytes)
    counts: dict[int, int] = {}
    for i in range(0, len(mv), 3):
        key = ((mv[i] >> 5) << 6) | ((mv[i + 1] >> 5) << 3) | (mv[i + 2] >> 5)
        counts[key] = counts.get(key, 0) + 1
    top_keys = [k for k, _ in sorted(counts.items(), key=lambda kv: -kv[1])[:limit]]
    pal = [((((k >> 6) & 7) * 36) + 18, (((k >> 3) & 7) * 36) + 18, ((k & 7) * 36) + 18) for k in top_keys]
    k2i = {k: idx for idx, k in enumerate(top_keys)}

    out = bytearray(f'\x1bPq"1;1;{w};{h}'.encode("ascii"))
    for idx, (pr, pg, pb) in enumerate(pal):
        out.extend(f"#{idx};2;{(pr * 100) // 255};{(pg * 100) // 255};{(pb * 100) // 255}".encode("ascii"))

    idx_map = bytearray(w * h)
    for p in range(w * h):
        o = p * 3
        r, g, b = mv[o], mv[o + 1], mv[o + 2]
        k = ((r >> 5) << 6) | ((g >> 5) << 3) | (b >> 5)
        found = k2i.get(k)
        if found is None:
            found = min(range(len(pal)), key=lambda ci: (r - pal[ci][0]) ** 2 + (g - pal[ci][1]) ** 2 + (b - pal[ci][2]) ** 2)
            k2i[k] = found
        idx_map[p] = found

    for band_y in range(0, h, 6):
        band_h = min(6, h - band_y)
        used: dict[int, bytearray] = {}
        for x in range(w):
            for dy in range(band_h):
                ci = idx_map[(band_y + dy) * w + x]
                row = used.setdefault(ci, bytearray(w))
                row[x] |= 1 << dy
        for ci, row in used.items():
            out.extend(f"#{ci}".encode("ascii"))
            out.extend(bytes(63 + m for m in row))
            out.extend(b"$")
        if band_y + 6 < h:
            out.extend(b"-")
    out.extend(b"\x1b\\")
    return bytes(out)
