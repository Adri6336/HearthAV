#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Make a listening strip of the new sound effects from the bundled PCM, optionally checking ALSA."""
import argparse
import io
from pathlib import Path
import subprocess
import sys
import wave

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "HearthAV/src/desktop_ui"))
from desktop_themes import THEMES
import voices

NEW = [t.bank for t in THEMES.values() if t.bank not in ("light", "alloy")]
RATE = 22050
FRAME = 4  # stereo, 16 bit


def example(cue, target):
    """Keep the original samples unmodified, with a short gap between instruments."""
    with wave.open(str(target), "wb") as out:
        out.setparams((2, 2, RATE, 0, "NONE", ""))
        for index, bank in enumerate(NEW):
            with wave.open(io.BytesIO(voices.audio(bank, cue))) as src:
                if src.getparams()[:3] != (2, 2, RATE):
                    raise ValueError("Unexpected format")
                if index:
                    out.writeframesraw(bytes(FRAME * int(.35 * RATE)))
                print(f"{out.tell()/RATE:.2f} s   {voices.BANKS[bank]}")
                out.writeframesraw(src.readframes(src.getnframes()))


def check_player():
    """Pass all bundled WAVs to the ALSA discard device. No default output or fallback."""
    count = 0
    for bank in voices.BANKS:
        if bank == "off":
            continue
        for cue in voices.CUES:
            subprocess.run(["/usr/bin/aplay", "-q", "-D", "null", "-t", "wav"],
                           input=voices.audio(bank, cue), check=True, timeout=6,
                           env={"HOME": "/nonexistent", "PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            count += 1
    print(f"{count} clips decoded by aplay -D null")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cue", choices=voices.CUES, default="scan-finished")
    parser.add_argument("--output", type=Path, help="Write a stereo WAV to this file")
    parser.add_argument("--check-alsa", action="store_true", help="Check every WAV on the ALSA null device")
    args = parser.parse_args()
    if not (args.output or args.check_alsa):
        parser.error("Choose --output and/or --check-alsa")
    if args.output:
        example(args.cue, args.output)
    if args.check_alsa:
        check_player()
