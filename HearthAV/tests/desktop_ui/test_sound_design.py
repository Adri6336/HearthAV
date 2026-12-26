# SPDX-License-Identifier: GPL-2.0-only
"""Measure the shipped desktop clips without a sound device, SciPy, GTK or a network."""
import hashlib
import io
import math
from pathlib import Path
import struct
import sys
import unittest
import wave
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import voices


class SoundDesign(unittest.TestCase):
    def test_archive_is_complete_and_original_banks_are_unchanged(self):
        banks = ("light", "alloy", "dew", "flash", "dial", "jelly", "disc")
        self.assertEqual(set(voices.BANKS), {*banks, "off"})
        legacy = hashlib.sha256()
        distinct = set()
        with zipfile.ZipFile(voices.BUNDLE) as archive:
            self.assertCountEqual(archive.namelist(),
                                  [f"{bank}/{cue}.wav" for bank in banks for cue in voices.CUES])
        for bank in banks:
            for cue in voices.CUES:
                with self.subTest(bank=bank, cue=cue):
                    data = voices.audio(bank, cue)
                    digest = hashlib.sha256(data).digest()
                    self.assertNotIn(digest, distinct)
                    distinct.add(digest)
                    bars, duration, peak = voices.waveform(bank, cue)
                    self.assertEqual(len(bars), 240)
                    self.assertEqual(max(bars), 52)
                    if bank in ("light", "alloy"):
                        legacy.update(digest)
                        continue
                    self.assertTrue(.12 <= duration <= 1.5)
                    self.assertTrue(-28 <= peak <= -5)
                    self.assertLessEqual(len(data), 300000)
                    with wave.open(io.BytesIO(data)) as wav:
                        self.assertEqual(wav.getparams()[:3], (2, 2, 22050))
                        raw = wav.readframes(wav.getnframes())
                        self.assertEqual(raw[:4] + raw[-4:], bytes(8))
                        mono = [(l + r) / 65536 for l, r in struct.iter_unpack("<hh", raw)]
                        rms_db = 10 * math.log10(sum(x * x for x in mono) / len(mono))
                        self.assertTrue(-40 <= rms_db <= -14)
        self.assertEqual(len(distinct), 147)
        self.assertEqual(legacy.hexdigest(), "30587e770b25463302990459ec585482f2ce5a1317aa8fb1cb89ccdc558f9c79")

    def test_critical_cue_attacks_survive_in_mono_across_all_new_timbres(self):
        # Check the rendered signal independently of the design score.
        for bank in ("dew", "flash", "dial", "jelly", "disc"):
            for cue, attacks in (("intrusion", (0, 132, 264, 523, 675)),
                                 ("match", (0, 147, 379)),
                                 ("protection-lost", (0, 152, 304, 551))):
                with self.subTest(bank=bank, cue=cue):
                    with wave.open(io.BytesIO(voices.audio(bank, cue))) as wav:
                        mono = [abs(l + r) for l, r in struct.iter_unpack("<hh", wav.readframes(wav.getnframes()))]
                    for attack in attacks:
                        start = round(attack * 22.05)
                        hit = max(mono[start:start + 1000])
                        self.assertGreater(hit, max(mono) * .28)
                        if start:
                            self.assertLess(max(mono[start - 220:start]), hit * .18)

    def test_mute_and_unrecognized_ids_are_never_archive_members(self):
        for bank, cue in (("off", "match"), ("dew", "install-ready"), ("dew/..", "review"),
                          ("flash", "../match"), ("disc", "setup-ready.wav")):
            with self.assertRaises(ValueError):
                voices.audio(bank, cue)
            self.assertIsNone(voices.waveform(bank, cue))
