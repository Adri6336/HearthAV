# SPDX-License-Identifier: GPL-2.0-only
"""Check presentation choices, suppression and player dispatch using only disposable homes."""
import io
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import wave

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import desktop_choices
import voices


class Choices(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.folder = self.home / "settings"
        self.file = self.folder / "sound"
        paths = patch.multiple(voices, CHOICE=self.file, LEVEL_CHOICE=self.folder / "sound-level",
                               _playing=None)
        paths.start()
        self.addCleanup(paths.stop)

    def test_round_trip_all_choices_no_partial_updates(self):
        self.assertEqual((voices.selected(), voices.selected_level(), voices.selected_volume()),
                         ("light", "all", "100"))
        self.assertEqual(voices.selected_event("match"), "default")
        self.assertFalse(self.folder.exists())
        for bank in voices.BANKS:
            voices.choose(bank)
            self.assertEqual(voices.selected(), bank)
            self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        voices.choose("dew")
        for choice in voices.EVENT_BANKS:
            voices.choose_event("match", choice)
            self.assertEqual(voices.selected_event("match"), choice)
            self.assertEqual(voices.event_bank("match"), "dew" if choice == "default" else choice)
            self.assertEqual(voices.event_bank("review"), "dew")
        for value in voices.VOLUMES:
            voices.choose_volume(value)
            self.assertEqual(voices.selected_volume(), value)
        with patch.object(os, "replace", side_effect=OSError("read only")), self.assertRaises(OSError):
            voices.choose("flash")
        self.assertEqual(voices.selected(), "dew")
        self.assertEqual({p.name for p in self.folder.iterdir()}, {"sound", "sound-volume", "sound-cue-match"})

    def test_invalid_choices_and_paths_cannot_reach_storage(self):
        for invalid in ["", "new", "../light", "light\n", "a" * 65536, "ß", None, {}, 50]:
            for write in [voices.choose, voices.choose_level, voices.choose_volume,
                          lambda x: voices.choose_event(x, "dew"), lambda x: voices.choose_event("match", x)]:
                with self.assertRaises(ValueError):
                    write(invalid)
        with self.assertRaises(ValueError):
            voices.choose_event("install-ready", "dew")
        self.assertFalse(self.folder.exists())

    def test_corrupt_and_unsafe_files_do_not_reenable_sound(self):
        self.folder.mkdir(mode=0o700)
        for data in [b"", b"\xff", b"dew\0", b"dew" + b" " * 14, b"flash" * 65000]:
            self.file.write_bytes(data)
            self.assertEqual(voices.selected(), "off")
        self.file.write_text("dew")
        self.file.chmod(0o666)
        self.assertEqual(voices.selected(), "off")
        self.file.chmod(0o600)
        with patch.object(os, "getuid", return_value=os.getuid() + 1):
            self.assertEqual(voices.selected(), "off")
        target = self.home / "target"
        os.link(self.file, target)
        self.assertEqual(voices.selected(), "off")
        self.file.unlink()
        os.mkfifo(self.file)
        self.assertEqual(voices.selected(), "off")
        self.file.unlink()
        self.file.symlink_to(target)
        self.assertEqual(voices.selected(), "off")
        voices.choose("dial")
        self.assertEqual(voices.selected(), "dial")
        self.assertEqual(target.read_text(), "dew")
        voices.LEVEL_CHOICE.write_bytes(b"all" * 8)
        self.assertEqual(voices.selected_level(), "silent")
        (self.folder / "sound-volume").write_text("9999")
        self.assertEqual(voices.selected_volume(), "25")
        (self.folder / "sound-cue-match").write_text("../intrusion")
        self.assertEqual(voices.event_bank("match"), "off")

    def test_folder_must_be_owned_and_not_redirected(self):
        other = self.home / "elsewhere"
        other.mkdir()
        self.folder.symlink_to(other)
        with self.assertRaises((OSError, ValueError)):
            voices.choose("dew")
        self.assertEqual(voices.selected(), "off")
        self.assertEqual(list(other.iterdir()), [])
        self.folder.unlink()
        self.folder.mkdir()
        self.folder.chmod(0o777)
        with self.assertRaises(ValueError):
            voices.choose("dew")
        self.assertEqual(voices.selected(), "off")

    def test_replace_is_anchored_even_if_directory_name_changes(self):
        original = self.home / "original"
        new = self.home / "replacement"
        new.mkdir()
        replace = os.replace

        def swap(*args, **kwargs):
            self.folder.rename(original)
            self.folder.symlink_to(new)
            replace(*args, **kwargs)

        with patch.object(desktop_choices.os, "replace", side_effect=swap):
            voices.choose("disc")
        self.assertEqual((original / "sound").read_text(), "disc")
        self.assertFalse((new / "sound").exists())
        self.assertEqual(voices.selected(), "off")

    def test_dispatch_and_mute_matrix_with_a_fixed_player(self):
        # All 21 cue names, 3 alert levels, 2 main banks, 3 overrides, preview and live.
        with patch.object(os, "access", return_value=True), patch.object(voices.subprocess, "Popen") as spawn, \
                patch.object(voices, "audio", side_effect=lambda bank, cue: bank.encode()) as audio:
            spawn.return_value.returncode = 0
            for bank in ("disc", "off"):
                voices.choose(bank)
                for level in ("all", "critical", "silent"):
                    voices.choose_level(level)
                    for cue in voices.CUES:
                        critical = cue in {"protection-lost", "match", "intrusion"}
                        for variant in ("dew", "default", "off"):
                            voices.choose_event(cue, variant)
                            for preview in (False, True):
                                spawn.reset_mock()
                                audio.reset_mock()
                                ok = Mock()
                                voices._emit(cue, voices.Preview() if preview else None, ok)
                                allowed = (bank != "off" and variant != "off" and
                                           (preview or level == "all" or level == "critical" and critical))
                                ok.assert_called_once_with(allowed)
                                if allowed:
                                    name = variant if variant != "default" else bank
                                    audio.assert_called_once_with(name, cue)
                                    spawn.return_value.communicate.assert_called_once_with(name.encode(), timeout=6)
                                else:
                                    audio.assert_not_called()
                                    spawn.assert_not_called()

    def test_silence_or_override_change_during_decode_cancels_old_cue(self):
        for change in (lambda: voices.choose("off"), lambda: voices.choose_level("silent"),
                       lambda: voices.choose_event("match", "flash")):
            voices.choose("disc")
            voices.choose_level("all")
            voices.choose_event("match", "dew")
            with patch.object(os, "access", return_value=True), patch.object(voices.subprocess, "Popen") as spawn, \
                    patch.object(voices, "audio", side_effect=lambda *_: (change(), b"clip")[1]):
                voices._emit("match", None, None)
                spawn.assert_not_called()

    def test_attenuation_preserves_shape_and_never_boosts_or_modifies_original(self):
        raw = voices.audio("flash", "match")

        def samples(data):
            with wave.open(io.BytesIO(data)) as stream:
                return [x for x, in struct.iter_unpack("<h", stream.readframes(stream.getnframes()))]

        full = samples(raw)
        for volume in voices.VOLUMES:
            result = samples(voices._attenuate(raw, volume))
            self.assertEqual(result, [round(s * int(volume) / 100) for s in full])
            self.assertEqual(voices.audio("flash", "match"), raw)
        self.assertIs(voices._attenuate(raw, "100"), raw)
        with self.assertRaises(ValueError):
            voices._attenuate(raw, "200")
        with patch.object(voices, "audio", return_value=raw[:-16]):
            self.assertIsNone(voices.waveform("flash", "match", volume="50"))
        _, _, peak = voices.waveform("flash", "match")
        _, _, half = voices.waveform("flash", "match", volume="50")
        self.assertAlmostEqual(peak - half, 6.02, places=2)
