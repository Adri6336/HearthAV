# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the two desktop banks from their scores. Requires numpy and scipy."""
from io import BytesIO
from pathlib import Path
from wave import open as wav
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from score import events
from synthesize import R, render


def build(output):
    with ZipFile(output, "w") as archive:
        for bank, voice in ((5, "light"), (0, "alloy")):
            for index, event in enumerate(events):
                frames = render(bank, index)[0]
                raw = BytesIO()
                with wav(raw, "wb") as stream:
                    stream.setparams((2, 2, R, len(frames), "NONE", ""))
                    stream.writeframes(frames.tobytes())
                archive.writestr(ZipInfo(f"{voice}/{event[1]}.wav"), raw.getvalue(), ZIP_DEFLATED)


if __name__ == "__main__":
    build(Path(__file__).resolve().parents[1]/"system/voices.zip")
