# SPDX-License-Identifier: GPL-2.0-only
"""Verify the Session 8 media record and listening sample without a display or audio device."""
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
import wave
import zipfile

LAB = Path(__file__).resolve().parents[1]
SYSTEM = LAB.parents[1] / "HearthAV/system"


class DesktopMedia(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cycles = json.loads((LAB / "state/benchmarks.json").read_bytes())["cycles"]

    def test_working_tree_matches_last_guest_measurement(self):
        # The Python build and kernel can differ. Compare the measured data.
        record = self.cycles[-1]
        host = json.loads(subprocess.check_output(
            [sys.executable, "-IB", LAB / "scripts/measure.py"], timeout=90))
        self.assertEqual(host["failing_cases"], [])
        for key in ("summary", "themes", "desktop_files", "legacy_digest", "signals", "failing_cases"):
            with self.subTest(field=key):
                self.assertEqual(host[key], record[key])

    def test_neon_rename_preserved_the_original_media(self):
        by_id = {cycle["cycle_id"]: cycle for cycle in self.cycles}
        before, after = by_id["C5"], by_id["C6"]
        self.assertIn("y2k", before["themes"])
        self.assertEqual(after["themes"], before["themes"] + ["xp"])
        old, new = before["desktop_files"], after["desktop_files"]
        self.assertEqual(len(old), 12)
        self.assertEqual(new.keys() - old.keys(), {"scene-xp.jpg", "voices-daybreak.zip"})
        for name, metadata in old.items():
            self.assertEqual(new[name], metadata, name)
        self.assertEqual(after["legacy_digest"], by_id["C0"]["legacy_digest"])

    def test_daybreak_sample_contains_the_four_shipped_cues_in_order(self):
        def pcm(data):
            with wave.open(io.BytesIO(data), "rb") as sound:
                self.assertEqual(sound.getparams()[:3], (2, 2, 22050))
                return sound.readframes(sound.getnframes())

        order = ("first-run", "activate", "scan-start", "scan-finished")
        with zipfile.ZipFile(SYSTEM / "voices-daybreak.zip") as bank:
            clips = [pcm(bank.read(f"daybreak/{cue}.wav")) for cue in order]
        gap = bytes(4 * (350 * 22050 // 1000))
        sample = pcm((LAB / "reports/daybreak.wav").read_bytes())
        self.assertEqual(sample, gap.join(clips))


if __name__ == "__main__":
    unittest.main()
