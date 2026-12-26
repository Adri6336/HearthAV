# SPDX-License-Identifier: GPL-2.0-only
"""Hand-scored sound-effect banks for the desktop. No samples or plug-ins."""
import numpy as np

from synthesize import F, attack, filt, frames, loudness_window, oscill, pcm16, peakdb, signal

# Each strike is (onset ms, frequency Hz, duration ms, relative gain).
# Keep the gesture across banks. Short, spaced pulses distinguish a warning
# even on a mono speaker or at a low volume.
GESTURES = {
    "activate": ((0, 362, 252, .85), (110, 542, 278, .72), (246, 724, 448, 1)),
    "deactivate": ((0, 724, 210, .73), (121, 542, 262, .87), (264, 362, 306, 1)),
    "resumed": ((0, 484, 166, .61), (78, 603, 252, .75), (186, 724, 358, 1)),
    "first-run": ((0, 271, 478, .7), (132, 406, 352, .6), (212, 543, 352, .8),
                  (390, 813, 545, .83), (409, 362, 489, .52), (628, 1085, 478, .35)),
    "setup-ready": ((0, 405, 263, .84), (88, 542, 241, .7),
                    (222, 813, 502, .91), (235, 271, 465, .55)),
    "test-failed": ((0, 589, 108, .9), (168, 589, 108, .9), (410, 312, 342, 1)),
    "offline-ready": ((0, 316, 328, .9), (224, 474, 401, .8), (233, 631, 386, .51)),
    "disconnected": ((0, 611, 146, .83), (154, 458, 173, .72), (302, 306, 155, 1)),
    "updated": ((0, 582, 127, .6), (85, 776, 216, 1)),
    "scan-start": ((0, 381, 211, .7), (62, 571, 268, .88)),
    "scan-finished": ((0, 455, 229, .65), (147, 683, 393, 1), (153, 342, 366, .48)),
    "scan-stopped": ((0, 536, 147, .7), (105, 301, 161, 1)),
    "quarantined": ((0, 664, 112, .6), (86, 442, 100, .7), (189, 221, 227, 1)),
    "restored-file": ((0, 221, 223, 1), (116, 442, 187, .75), (237, 664, 256, .78)),
    "report-saved": ((0, 377, 133, 1), (48, 754, 186, .47)),
    "advisory": ((0, 486, 232, 1),),
    "review": ((0, 446, 184, .85), (290, 596, 299, 1)),
    "incomplete": ((0, 559, 120, .75), (151, 559, 120, .78), (475, 418, 299, 1)),
    "protection-lost": ((0, 758, 126, 1), (152, 615, 126, 1),
                        (304, 483, 126, 1), (551, 351, 340, .91)),
    "match": ((0, 581, 117, 1), (147, 581, 117, 1), (379, 871, 261, .96)),
    "intrusion": ((0, 744, 104, .93), (132, 744, 104, .97), (264, 744, 104, 1),
                  (523, 558, 118, 1), (675, 837, 219, 1)),
}

TAU = 2 * np.pi
URGENT = {"protection-lost", "match", "intrusion"}


def dew(t, hz):
    """Dew Drop. A bubble rises into a glass overtone and a small reflected plink."""
    p = oscill(t, hz, -5.7, .018)
    body = np.sin(p + .27 * np.sin(2 * p) * np.exp(-t / .04))
    rim = .33 * np.sin(p * 2.014) * np.exp(-t / .093)
    sparkle = .105 * np.sin(p * 4.112) * np.exp(-t / .052)
    reflection = .18 * np.sin(p * 1.004) * attack(t, .048)
    return (body + rim + sparkle + reflection) * np.exp(-t / .185)


def flash(t, hz):
    """Pixel Flash. A short electric zip with a two-sided metallic shimmer."""
    p = oscill(t, hz, 3.4, .012)
    fm = np.sin(p + 1.42 * np.sin(2.01 * p) * np.exp(-t / .041))
    grain = np.sin(3 * p + .62 * np.sin(t * TAU * 17))
    edge = .17 * np.sin(5.01 * p) * np.exp(-t / .057)
    return (fm + edge + .24 * grain + .39 * np.sin(p / 2)) * np.exp(-t / .126)


def dial(t, hz):
    """Dial Tone. A small, harmonically limited pulse wave through a stepped DAC."""
    p = TAU * hz * t
    pulse = np.sin(p) + .265 * np.sin(3 * p) + .118 * np.sin(5 * p) + .06 * np.sin(7 * p)
    # A tiny second oscillator comes in after the initial, square-edged tick.
    pulse += .22 * np.sin(1.5 * p) * attack(t, .034)
    quantized = np.rint(47 * pulse * np.exp(-t / .124)) / 47
    return filt(np.repeat(quantized[::4], 4)[:len(t)], 4240, order=4)


def jelly(t, hz):
    """Jelly Keys. Rounded rubber attack, springy pitch decay and a velvet fundamental."""
    p = oscill(t, hz, 6.4, .009) + 1.85 * np.sin(t * TAU * 10) * np.exp(-t / .065)
    bounce = np.sin(p) + .32 * np.sin(p / 2)
    pop = .28 * np.sin(p * 1.999) * np.exp(-t / .052)
    return (bounce + pop) * (.9 + .1 * np.cos(t * TAU * 12)) * np.exp(-t / .134)


def disc(t, hz):
    """Silver Disc. A dry switch contact under a softly chorused electric tine."""
    p = oscill(t, hz, .22, .029)
    body = .69 * np.sin(.5 * p) + .75 * np.sin(p) + .38 * np.sin(1.009 * p)
    impact = .42 * np.sin(2.7 * p) + .17 * np.sin(4.32 * p) + .26 * np.sin(6.04 * p)
    return body * np.exp(-t / .194) + impact * np.exp(-t / .022)


def daybreak(t, hz):
    """Daybreak. Felt key, a fine bell edge, then a slow, slightly detuned pad."""
    p = oscill(t, hz, .16, .021)
    tine = np.sin(p + .47 * np.sin(2.001 * p) * np.exp(-t / .051))
    bell = .31 * np.sin(2.006 * p) + .13 * np.sin(3.014 * p) + .083 * np.sin(5.387 * p)
    hammer = .14 * np.sin(4.21 * p) * np.exp(-t / .024)
    drift = .065 * np.sin(TAU * 4.7 * t)
    pad = .49 * np.sin(.5 * p + drift) + .23 * np.sin(.5021 * p - drift)
    pad += .16 * np.sin(1.5 * p + drift) + .18 * np.sin(.9967 * p)
    return (.84 * tine * np.exp(-t / .218) + bell * np.exp(-t / .098) + hammer
            + pad * attack(t, .064) * np.exp(-t / .37))


WARM_CUES = {"first-run", "setup-ready", "activate", "resumed", "scan-finished", "offline-ready"}


def sunrise(mix, root):
    """Let a pair of softer reeds swell under the longer welcome and completion sounds."""
    t = np.arange(len(mix)) / F
    swell = attack(t, .12) * np.exp(-t / 1.5) * attack(t[::-1], .53)
    center = np.sin(TAU * root * t)
    for channel, drift in enumerate((.9991, 1.0009)):
        phase = TAU * root * t * drift + .046 * np.sin(t * TAU * 5.1)
        reed = .19 * center + .13 * np.sin(phase) + .17 * np.sin(1.5 * phase + .62)
        reed += .17 * np.sin(2 * phase) + .12 * np.sin(3 * phase + .35)
        reed += .052 * np.sin(6.001 * phase) + .025 * np.sin(8.004 * phase)
        # Let the high partials arrive late, with the direct sound centered.
        reed += attack(t, .37) * (.09 * np.sin(4 * phase) + .038 * np.sin(5 * phase))
        mix[:, channel] += 1.32 * swell * reed


def chamber(mix, tail):
    """Compose the short stereo room from two diffuse, darkening reflection tails."""
    t = np.arange(frames(tail)) / F
    envelope = attack(t, .026) * np.exp(-t / .091) * attack(t[::-1], .058)
    dry = mix.mean(axis=1)
    common = np.random.default_rng(24020).standard_normal(len(t))
    for side in (0, 1):
        scatter = common + np.random.default_rng(24021 + side).standard_normal(len(t))
        air = filt(scatter, 5200) * np.exp(-t / .063)
        body = filt(scatter, 1920)
        impulse = envelope * (air + body)
        impulse *= .155 / np.linalg.norm(impulse)
        mix[:, side] += signal.fftconvolve(dry, impulse)[:len(dry)]


# The small channel time differences are reserved for the reflections.
# The first arrival and the urgent pulses stay near the center.
INSTRUMENTS = {
    "dew": (dew, .004, 63, 97, .155),
    "flash": (flash, .002, 36, 54, .102),
    "dial": (dial, .002, 14, 19, .039),
    "jelly": (jelly, .005, 39, 65, .087),
    "disc": (disc, .003, 29, 52, .11),
    "daybreak": (daybreak, .007, 41, 72, .123),
}


def effect(bank, cue):
    """Render one stereo PCM effect offline at the same sample rate as the old banks."""
    voice, rise, left, right, wet = INSTRUMENTS[bank]
    urgent = cue in URGENT
    taps = GESTURES[cue]
    # Reserve space for the room only on the new, non-critical effects.
    room = 0
    if bank == "daybreak" and not urgent:
        room = 365 if cue in WARM_CUES else 165
    n = frames(max(start + length for start, _, length, _ in taps) + (room or right) + 12)
    mix = np.zeros((n, 2))
    for i, (start, hz, length, gain) in enumerate(taps):
        t = np.arange(frames(length)) / F
        x = voice(t, hz)
        if urgent:
            # Keep the same double-edge and release across the three critical signals.
            x += .32 * np.sin(2 * TAU * hz * t) * np.exp(-t / .11)
            x *= .86 + .14 * np.cos(30 * TAU * t)
        x *= gain * attack(t, rise) * attack(t[::-1], min(.072, length * .00029))
        pos = frames(start + 4)
        pan = (1 if i % 2 else -1) * (.025 if urgent else .12)
        mix[pos:pos + len(t)] += x[:, None] * np.array([1 - pan, 1 + pan])
    if room and cue in WARM_CUES:
        sunrise(mix, taps[0][1] / 2)
    mono = mix.mean(axis=1)
    for channel, delay in enumerate((left, right)):
        k = frames(delay)
        mix[k:, channel] += mono[:-k] * wet * (.24 if urgent else 1)
    if room:
        chamber(mix, room)
    mix = filt(filt(mix, 86, "highpass"), 7650, order=4)
    mix *= attack(np.arange(n)[::-1] / F, .012)[:, None]
    target = -20.2 if urgent else -23.4
    if cue in ("updated", "scan-start", "report-saved", "advisory"):
        target -= 2
    mix *= 10 ** (min(target - loudness_window(mix), -8 - peakdb(mix)) / 20)
    down = signal.resample_poly(mix, 1, 2, axis=0, window=("kaiser", 9.0))
    return pcm16(down, 10000 + 100 * tuple(INSTRUMENTS).index(bank) + tuple(GESTURES).index(cue))
