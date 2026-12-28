# SPDX-License-Identifier: GPL-2.0-only
"""Measure the shipped desktop clips without a sound device, SciPy, GTK or a network."""
import hashlib
import io
import math
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import wave
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import voices


class SoundDesign(unittest.TestCase):
    def test_archive_is_complete_and_original_banks_are_unchanged(self):
        banks = ("light", "alloy", "dew", "flash", "dial", "jelly", "disc", "daybreak")
        self.assertEqual(set(voices.BANKS), {*banks, "off"})
        legacy = hashlib.sha256()
        distinct = set()
        self.assertEqual(hashlib.sha256(voices.BUNDLE.read_bytes()).hexdigest(),
                         "09f248c2cc697531fd39c306172ca9ed5910be34dc3b2531666c133ee83d370f")
        for path in {voices.archive_for(bank) for bank in banks}:
            with zipfile.ZipFile(path) as archive:
                self.assertCountEqual(archive.namelist(), [
                    f"{bank}/{cue}.wav" for bank in banks if voices.archive_for(bank) == path for cue in voices.CUES
                ])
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
                    max_duration = 3.4 if (bank == "daybreak" and cue == "setup-ready") else 1.5
                    self.assertTrue(.12 <= duration <= max_duration)
                    self.assertTrue(-28 <= peak <= -5)
                    self.assertLessEqual(len(data), 300000)
                    with wave.open(io.BytesIO(data)) as wav:
                        self.assertEqual(wav.getparams()[:3], (2, 2, 22050))
                        raw = wav.readframes(wav.getnframes())
                        self.assertEqual(raw[:4] + raw[-4:], bytes(8))
                        mono = [(l + r) / 65536 for l, r in struct.iter_unpack("<hh", raw)]
                        rms_db = 10 * math.log10(sum(x * x for x in mono) / len(mono))
                        self.assertTrue(-40 <= rms_db <= -14)
        self.assertEqual(len(distinct), 168)
        self.assertEqual(legacy.hexdigest(), "30587e770b25463302990459ec585482f2ce5a1317aa8fb1cb89ccdc558f9c79")

    def test_critical_cue_attacks_survive_in_mono_across_all_new_timbres(self):
        # Check the rendered signal independently of the design score.
        for bank in ("dew", "flash", "dial", "jelly", "disc", "daybreak"):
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

    def test_daybreak_room_preserves_mono_power_at_each_volume(self):
        # Averaging the channels should cost < 1 dB, and < 0.1 dB on dry critical cues.
        for cue in voices.CUES:
            raw = voices.audio("daybreak", cue)
            for volume in voices.VOLUMES:
                with self.subTest(cue=cue, volume=volume):
                    with wave.open(io.BytesIO(voices._attenuate(raw, volume))) as wav:
                        frames = wav.readframes(wav.getnframes())
                    mono = stereo = 0
                    for l, r in struct.iter_unpack("<hh", frames):
                        mono += (l + r) ** 2
                        stereo += 2 * (l * l + r * r)
                    self.assertGreater(mono, 0)
                    limit = .1 if cue in voices.CRITICAL_CUES else 1.
                    self.assertLess(10 * math.log10(stereo / mono), limit)

    def test_mute_and_unrecognized_ids_are_never_archive_members(self):
        for bank, cue in (("off", "match"), ("dew", "install-ready"), ("dew/..", "review"),
                          ("flash", "../match"), ("disc", "setup-ready.wav")):
            with self.assertRaises(ValueError):
                voices.audio(bank, cue)
            self.assertIsNone(voices.waveform(bank, cue))

    def test_bad_pack_does_not_reach_a_player_even_at_full_volume(self):
        original = voices.audio("dew", "match")
        with tempfile.TemporaryDirectory() as folder, patch.object(voices, "BUNDLE", Path(folder) / "voices.zip"), \
                patch.object(voices, "CHOICE", Path(folder) / "sound"), \
                patch.object(voices, "LEVEL_CHOICE", Path(folder) / "level"), \
                patch.object(voices.os, "access", return_value=True), patch.object(voices.subprocess, "Popen") as spawn:
            voices.choose("dew")
            def failed_playback():
                result = Mock()
                self.assertIsNone(voices.waveform("dew", "match"))
                voices._emit("match", None, result)
                result.assert_called_once_with(False)
                spawn.assert_not_called()

            for raw in (original[:-4], b"broken" * 200, original + b"x", bytes(300001)):
                with zipfile.ZipFile(voices.archive_for("dew"), "w", zipfile.ZIP_DEFLATED) as bank:
                    bank.writestr("dew/match.wav", raw)
                failed_playback()
            with zipfile.ZipFile(voices.archive_for("dew"), "w", zipfile.ZIP_DEFLATED) as bank:
                bank.writestr("dew/match.wav", original)
            with patch.object(zipfile.ZipFile, "read", side_effect=zlib.error()):
                failed_playback()
