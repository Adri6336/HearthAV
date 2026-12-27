#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline Session 8 inventory and signal measurements. Never open an audio device."""
import hashlib
import io
import json
import math
from pathlib import Path
import platform
import struct
import sys
import wave

UI = Path(__file__).resolve().parents[3] / "HearthAV/src/desktop_ui"
sys.path.insert(0, str(UI))
import voices

LEGACY = ("light", "alloy")


def inspect(data):
    with wave.open(io.BytesIO(data)) as stream:
        if stream.getparams()[:3] != (2, 2, 22050):
            raise ValueError("Unexpected PCM format")
        count = stream.getnframes()
        raw = stream.readframes(count)
        if len(raw) != count * 4 or count < 240 or len(data) > 300000:
            raise ValueError("Unexpected PCM size")
    pairs = list(struct.iter_unpack("<hh", raw))
    peak = max(abs(x) for pair in pairs for x in pair)
    mono_power = sum(((left + right) / 2) ** 2 for left, right in pairs) / count
    return (round(count / 22.05, 1), round(20 * math.log10(peak / 32768), 2),
            round(10 * math.log10(mono_power / 32768 ** 2), 2),
            max(abs(x) for pair in (pairs[0], pairs[-1]) for x in pair))


def downmix_losses(bank):
    """Compare stereo power with the mean channel at each player volume."""
    losses = {}
    for cue in voices.CUES:
        raw = voices.audio(bank, cue)
        levels = {}
        for volume in voices.VOLUMES:
            with wave.open(io.BytesIO(voices._attenuate(raw, volume))) as stream:
                samples = struct.iter_unpack("<hh", stream.readframes(stream.getnframes()))
            left, right = zip(*samples)
            channel = sum(x * x for x in left) + sum(x * x for x in right)
            folded = sum((a + b) ** 2 for a, b in zip(left, right))
            levels[volume] = 10 * math.log10(2 * channel / folded)
        losses[cue] = levels
    return losses


def measure():
    themes = ["classic"]
    if (UI / "desktop_themes.py").exists():
        from desktop_themes import THEMES
        themes = list(THEMES)
    banks = [k for k in voices.BANKS if k != "off"]
    seen, legacy, fail = set(), hashlib.sha256(), []
    metrics = {}
    for bank in banks:
        rows = []
        for cue in voices.CUES:
            data = voices.audio(bank, cue)
            row = inspect(data)
            rows.append(row)
            digest = hashlib.sha256(data).digest()
            if bank in LEGACY:
                legacy.update(digest)
            if digest in seen:
                fail.append([bank, cue, "duplicate"])
            seen.add(digest)
            if bank not in LEGACY:
                ms, peak, mono, edge = row
                if not (120 <= ms <= 1500 and -28 <= peak <= -5 and -40 <= mono <= -14 and edge == 0):
                    fail.append([bank, cue, *row])
        metrics[bank] = {key: [min(xs), max(xs)] for key, xs in
                         zip(("ms", "peak_dbfs", "mono_rms_dbfs", "edge"), zip(*rows))}
    if "daybreak" in banks:
        losses = downmix_losses("daybreak")
        for critical, key in ((True, "critical"), (False, "other")):
            readings = [value for cue, values in losses.items() if (cue in voices.CRITICAL_CUES) == critical
                        for value in values.values()]
            metrics["daybreak"][f"{key}_mono_loss_db"] = [round(f(readings), 4) for f in (min, max)]
            if max(readings) >= (.1 if critical else 1.):
                fail.append(["daybreak", key, "mono loss", max(readings)])
    system = UI.parents[1] / "system"
    media = {}
    for pattern in ("scene-*.jpg", "voices*.zip"):
        for path in sorted(system.glob(pattern)):
            payload = path.read_bytes()
            media[path.name] = {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    return {
        "desktop_files": media,
        "vm_kernel": platform.release(), "python": platform.python_version(),
        "summary": {"themes": len(themes), "banks": len(banks), "cues": len(voices.CUES),
                    "unique_wavs": len(seen), "combinations": len(themes) * len(banks),
                    "invalid": len(fail)},
        "themes": themes, "signals": metrics, "legacy_digest": legacy.hexdigest(),
        "failing_cases": fail,
    }


if __name__ == "__main__":
    print(json.dumps(measure(), sort_keys=True, indent=2))
