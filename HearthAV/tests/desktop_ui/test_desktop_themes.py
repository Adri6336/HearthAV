# SPDX-License-Identifier: GPL-2.0-only
"""Check the static skins and sound pairings without GTK or a display."""
import hashlib
from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import desktop_choices
from desktop_themes import ARTWORK, BACKDROPS, THEMES, inspector_stylesheet, scene_key, stylesheet
import voices


def luminance(color):
    channels = [int(color[k:k+2], 16) / 255 for k in (1, 3, 5)]
    linear = [v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4 for v in channels]
    return sum(x * w for x, w in zip(linear, (.2126, .7152, .0722)))


def contrast(a, b):
    low, high = sorted((luminance(a), luminance(b)))
    return (high + .05) / (low + .05)


def swatches(gradient):
    return re.findall(r"#[0-9a-fA-F]{6}", gradient)


def contrasts(theme):
    """Return samples for specified tokens and all hex stops on the control gradients."""
    c = theme.colors
    for color in (c.ink, c.muted):
        yield "text", contrast(color, c.paper)
        yield "text", contrast(color, c.hover)
    yield "text", contrast(c.on_primary, c.primary)
    yield "text", contrast(c.light, c.display)
    yield "focus", contrast(c.focus, c.paper)
    yield "focus", contrast(c.focus, c.hover)
    yield "focus", contrast(c.on_primary, c.primary)
    for ink, fill in c.states:
        yield "text", contrast(ink, fill)
        yield "text", contrast(ink, c.paper)
        yield "text", contrast(c.ink, fill)
        yield "text", contrast(c.muted, fill)
    for fill in swatches(theme.control):
        for ink in (c.ink, c.muted, *(color for color, _ in c.states)):
            yield "text", contrast(ink, fill)
        yield "focus", contrast(c.focus, fill)
    for fill in swatches(theme.action):
        yield "text", contrast(c.on_primary, fill)
    for fill in swatches(theme.titlebar):
        yield "text", contrast("#ffffff", fill)
    for foreground in ("#f6fcff", "#d4dce3", "#87ecaf", "#ffcd84", "#ff9696"):
        yield "text", contrast(foreground, c.display)


class ThemeTests(unittest.TestCase):
    def test_names_pairings_and_scenes_are_closed_sets(self):
        self.assertEqual(list(THEMES), ["classic", "aero", "y2k", "desk98", "tangerine", "hifi", "xp"])
        self.assertEqual(THEMES["aero"].name, "Frutiger Aero")
        self.assertEqual(THEMES["y2k"].name, "Neon")
        self.assertEqual((THEMES["xp"].name, THEMES["xp"].bank), ("Luna XP", "daybreak"))
        self.assertEqual(ARTWORK["xp"], "Rolling hills")
        self.assertEqual(len({t.bank for t in THEMES.values()}), len(THEMES))
        self.assertEqual(set(ARTWORK), set(THEMES) | {"match", "shield"})
        self.assertEqual(set(BACKDROPS), {"on", "off"})
        for key, theme in THEMES.items():
            self.assertRegex(key, r"^[a-z0-9]{1,16}$")
            self.assertIn(theme.bank, voices.BANKS)
            self.assertNotEqual(theme.bank, "off")
            for artwork in ARTWORK:
                self.assertEqual(scene_key(key, artwork), key if artwork == "match" else artwork)
            self.assertEqual(scene_key(key, "../../outside"), "shield")
        self.assertEqual(scene_key("../shell", "match"), "shield")

    def test_neon_reopens_prior_chrome_choices_without_rewriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, catalog in (("theme", THEMES), ("artwork", ARTWORK)):
                path = Path(tmp) / name
                path.write_bytes(b"y2k")
                path.chmod(0o600)
                key = desktop_choices.read(path, catalog, missing="", invalid="")
                self.assertEqual(key, "y2k")
                self.assertEqual(THEMES[key].name, "Neon")
                self.assertEqual(THEMES[key].bank, "flash")
                self.assertEqual(scene_key("xp", key), "y2k")
                self.assertEqual(path.read_bytes(), b"y2k")

    def test_all_themes_are_independent_of_the_bank(self):
        with tempfile.TemporaryDirectory() as tmp:
            theme_path, bank_path = Path(tmp) / "theme", Path(tmp) / "sound"
            for key in THEMES:
                desktop_choices.write(theme_path, key, THEMES)
                for bank in voices.BANKS:
                    desktop_choices.write(bank_path, bank, voices.BANKS)
                    self.assertEqual(desktop_choices.read(theme_path, THEMES, missing="", invalid=""), key)
                    self.assertEqual(desktop_choices.read(bank_path, voices.BANKS, missing="", invalid=""), bank)
            self.assertEqual(set(Path(tmp).iterdir()), {theme_path, bank_path})
            for bad in ("desktop", "classic\n", "../new", "file:///tmp/evil", "url(test)"):
                with self.assertRaises(ValueError):
                    desktop_choices.write(theme_path, bad, THEMES)
                theme_path.write_text("!" + bad)
                self.assertEqual(desktop_choices.read(theme_path, THEMES, missing="", invalid="classic"),
                                 "classic")

    def test_fixed_stills_have_jpeg_envelopes_and_distinct_contents(self):
        hashes = set()
        for key in THEMES:
            raw = (_paths.HEARTH_ROOT / f"system/scene-{key}.jpg").read_bytes()
            self.assertEqual(raw[:2], b"\xff\xd8")
            self.assertEqual(raw[-2:], b"\xff\xd9")
            self.assertLess(len(raw), 1_500_000)
            hashes.add(hashlib.sha256(raw).digest())
        self.assertEqual(len(hashes), len(THEMES))

    def test_rules_cannot_reach_other_windows(self):
        sheet = stylesheet().decode("ascii")
        self.assertNotIn("url(", sheet)
        self.assertNotIn("@import", sheet)
        for block in sheet.split("}"):
            selectors = block.partition("{")[0]
            for selector in selectors.split(","):
                if selector.strip():
                    self.assertRegex(selector.strip(), r"^#hearth \.(?:skin-[a-z0-9]+|console)\b")
        for key in THEMES:
            self.assertIn(f"#hearth .skin-{key} .theme-tile", sheet)

    def test_inspector_rules_are_local_to_the_drawer_and_never_load_photos(self):
        sheet = inspector_stylesheet().decode("ascii")
        for token in ("url(", "@import", "wallpaper", "theme-tile"):
            self.assertNotIn(token, sheet)
        for block in sheet.split("}"):
            for selector in block.partition("{")[0].split(","):
                if selector.strip():
                    self.assertRegex(selector.strip(), r"^#hearth \.skin-[a-z0-9]+\.drawer\b")
        for key in THEMES.keys() - {"classic"}:
            self.assertIn(f"#hearth .skin-{key}.drawer .status.danger", sheet)

    def test_contrast_targets_for_text_focus_and_severity(self):
        for key, theme in THEMES.items():
            with self.subTest(theme=key):
                pairs = list(contrasts(theme))
                for category, minimum in (("text", 4.5), ("focus", 3.)):
                    ratios = [ratio for kind, ratio in pairs if kind == category]
                    self.assertGreaterEqual(min(ratios), minimum, category)


if __name__ == "__main__":
    unittest.main()
