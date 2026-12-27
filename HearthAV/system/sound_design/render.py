# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the desktop banks from their scores. Only this offline step needs NumPy and SciPy."""
from io import BytesIO
from pathlib import Path
from wave import open as wav
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from earcons import INSTRUMENTS, effect
from score import events
from synthesize import R, render


def write_cue(archive, bank, name, frames):
    raw = BytesIO()
    with wav(raw, "wb") as stream:
        stream.setparams((2, 2, R, len(frames), "NONE", ""))
        stream.writeframes(frames.tobytes())
    archive.writestr(ZipInfo(f"{bank}/{name}.wav"), raw.getvalue(), ZIP_DEFLATED)


def build(output):
    with ZipFile(output, "w") as archive:
        for bank, voice in ((5, "light"), (0, "alloy")):
            for index, event in enumerate(events):
                write_cue(archive, voice, event[1], render(bank, index)[0])
    for voice in INSTRUMENTS:
        with ZipFile(Path(output).with_name(f"voices-{voice}.zip"), "w") as archive:
            for event in events:
                write_cue(archive, voice, event[1], effect(voice, event[1]))


if __name__ == "__main__":
    build(Path(__file__).resolve().parents[1] / "voices.zip")
