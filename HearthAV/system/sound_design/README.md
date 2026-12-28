# HearthAV sound design

The two original banks live in `system/voices.zip`. [score.py](score.py)
and [synthesize.py](synthesize.py) are their source. The separate installer
piece, [Orbit](orbit.py), is unchanged.

[earcons.py](earcons.py) scores 21 desktop events by onset, frequency,
length and gain. It implements six new instruments with numerical oscillators,
envelopes, hand-set harmonics, filters, short reflections and deterministic
PCM conversion. No sound generator service, sample pack, recordings or
third-party notification sounds were used. The first five instruments share
`GESTURES` strike times, while **Daybreak** carries its own bespoke Eb-major
Windows XP multi-instrument score and voicings. Critical attacks stay near the
stereo center with identical onset times, short gaps and reduced reflections.
Listen for the same paired attacks on different speakers. Recognition and
urgency still need listener tests.

| Bank | Instrument | Desktop file |
| --- | --- | --- |
| Dew Drop | Rising pitch, delayed reflection and glassy partials | `voices-dew.zip` |
| Pixel Flash | Frequency modulation, a decaying edge and a lower tone | `voices-flash.zip` |
| Dial Tone | Stepped pulse waveform with a short second oscillator | `voices-dial.zip` |
| Jelly Keys | Bending pitch and a rounded, spring-like onset | `voices-jelly.zip` |
| Silver Disc | A short mechanical impact and a detuned electric tine | `voices-disc.zip` |
| Daybreak | Electric piano, harp, marimba, balloon pop, celesta and brass-bell alerts | `voices-daybreak.zip` |

**Daybreak** evokes early-2000s Windows XP Luna with five dedicated acoustic-digital
voices (`_xp_epiano`, `_xp_harp`, `_xp_marimba`, `_xp_balloon`, and `_xp_brass_bell`)
and its own Eb-major/Bb-major/C-minor score (`DAYBREAK_SCORE`). Seven welcome and
completion fanfares add a mono-coherent warm pad and a 240–280 ms studio room tail
(with `setup-ready` extended into a ~3.2 s Windows XP boot-up style EbMaj9 sunrise
fanfare with a 480 ms hall tail). Everyday UI, device and file cues use a bright
130–150 ms room without a sustained pad.
The three critical alerts (`match`, `protection-lost`, `intrusion`) use dry,
centered brass-bell chordal pulses preserving the shared critical onset timings and
gaps so they remain unambiguous on mono speakers. All of these sounds use HearthAV's
own original synthesis and scores.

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
