# HearthAV sound design

The two original banks live in `system/voices.zip`. [score.py](score.py)
and [synthesize.py](synthesize.py) are their source. The separate installer
piece, [Orbit](orbit.py), is unchanged.

[earcons.py](earcons.py) scores 21 desktop events by onset, frequency,
length and gain. It implements six new instruments with numerical oscillators,
envelopes, hand-set harmonics, filters, short reflections and deterministic
PCM conversion. No sound generator service, sample pack, recordings or
third-party notification sounds were used. The strike times stay constant across the six
instruments. Release lengths vary. Critical attacks stay near the stereo
center with short gaps and reduced reflections. Listen for the same paired
attacks on different speakers. Recognition and urgency still need listener tests.

| Bank | Instrument | Desktop file |
| --- | --- | --- |
| Dew Drop | Rising pitch, delayed reflection and glassy partials | `voices-dew.zip` |
| Pixel Flash | Frequency modulation, a decaying edge and a lower tone | `voices-flash.zip` |
| Dial Tone | Stepped pulse waveform with a short second oscillator | `voices-dial.zip` |
| Jelly Keys | Bending pitch and a rounded, spring-like onset | `voices-jelly.zip` |
| Silver Disc | A short mechanical impact and a detuned electric tine | `voices-disc.zip` |
| Daybreak | Soft electric keys, bell overtones and a stereo reed swell | `voices-daybreak.zip` |

**Daybreak** evokes an early-2000s desktop with a short reflected key strike.
Six welcome and completion cues add a slow reed layer and a longer room tail.
Shorter effects use a 165 ms room. The three critical cues skip the sustained
layer and diffuse reflections so their short gaps remain clear on a mono
speaker. All of these sounds use HearthAV's own event score.

## Reproduce the files

Only rebuilding requires NumPy and SciPy. From the repository root, use
[render.py](render.py) to render into a disposable directory and compare
all seven archives to the working tree. Record the installed Python, NumPy,
SciPy and zlib versions when comparing across machines. Run the script
directly only to replace the archives intentionally.

```sh
out=$(mktemp -d)
PYTHONPATH=HearthAV/system/sound_design python3 -B -c \
  'import sys, render; render.build(sys.argv[1])' "$out/voices.zip"
for file in "$out"/voices*.zip
do
  cmp "$file" "HearthAV/system/$(basename "$file")" || break
done
python3 -B -m unittest HearthAV/tests/desktop_ui/test_sound_design.py \
  HearthAV/tests/desktop_ui/test_desktop_choices.py
```

Desktop files contain 16-bit stereo WAV at 22,050 Hz. The player opens a
single named entry. [voices.py](../../src/desktop_ui/voices.py) handles
volume, suppression and controlled previews. Each archive stays within the
existing 4 MiB per-file integrity limit. Rescue retains the original archive.

The [listening sample](../../../research/personalization/reports/scan-finished.wav)
compares “Scan finished” in the first five instruments above. A separate
[Daybreak sample](../../../research/personalization/reports/daybreak.wav)
contains four noncritical cues. Both use the original WAV samples with 350 ms
gaps. To compare an event across all six instruments or recreate the Daybreak
sample, run the commands below and open the output files manually.

```sh
python3 -IB research/personalization/scripts/sample.py --cue activate --output "$out/activate.wav"
python3 -IB research/personalization/scripts/sample.py --daybreak --output "$out/daybreak.wav"
```

Pass `--check-alsa` to decode all clips to ALSA's null device. This checks file
acceptance without sending them to speakers. See the
[measurement protocol](../../../research/personalization/DEFENSE_METRICS_SPEC.md)
for bounds and limitations.
