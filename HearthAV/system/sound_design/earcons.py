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


def _hz(midi):
    return 440.0 * 2.0 ** ((midi - 69) / 12.0)


def _xp_epiano(t, hz):
    """Glossy early-2000s electric piano: warm FM tine, soft bell shimmer, felt hammer."""
    p = oscill(t, hz, .08, .016)
    tine = np.sin(p + .58 * np.sin(2.001 * p) * np.exp(-t / .048))
    bell = .24 * np.sin(3.004 * p) * np.exp(-t / .115) + .10 * np.sin(5.018 * p) * np.exp(-t / .062)
    hammer = .16 * np.sin(4.17 * p) * np.exp(-t / .018)
    body = .26 * np.sin(.5 * p) * np.exp(-t / .34)
    return (.86 * tine + body) * np.exp(-t / .29) + bell + hammer


def _xp_harp(t, hz):
    """Sunlit concert harp / celesta: crisp plucked overtones and sympathetic warmth."""
    p = oscill(t, hz, .05, .012)
    body = .82 * np.sin(p) * np.exp(-t / .33) + .18 * np.sin(.5 * p) * np.exp(-t / .41)
    partials = (
        .36 * np.sin(2.0 * p) * np.exp(-t / .19)
        + .18 * np.sin(3.003 * p) * np.exp(-t / .115)
        + .10 * np.sin(4.008 * p) * np.exp(-t / .072)
        + .045 * np.sin(6.015 * p) * np.exp(-t / .040)
    )
    return body + partials


def _xp_marimba(t, hz):
    """Warm rosewood marimba: woody modal overtones and soft felt mallet click."""
    p = oscill(t, hz, .35, .007)
    fund = .95 * np.sin(p) * np.exp(-t / .165)
    over = .28 * np.sin(3.98 * p) * np.exp(-t / .024)
    mallet = .14 * np.sin(9.15 * p) * np.exp(-t / .008)
    return fund + over + mallet


def _xp_balloon(t, hz):
    """XP taskbar balloon pop: upward resonant hollow bubble with crisp glassy tip."""
    p = oscill(t, hz, -3.8, .014)
    shell = .92 * np.sin(p + .16 * np.sin(2.0 * p) * np.exp(-t / .028)) * np.exp(-t / .115)
    tip = .19 * np.sin(3.012 * p) * np.exp(-t / .044)
    return shell + tip


def _xp_brass_bell(t, hz):
    """Authoritative warm XP alert strike: orchestral brass-bell formants and crisp mallet."""
    p = oscill(t, hz, .10, .010)
    core = np.sin(p + .42 * np.sin(2.0 * p) * np.exp(-t / .055))
    brass = .34 * np.sin(2.0 * p) * np.exp(-t / .12) + .18 * np.sin(3.0 * p) * np.exp(-t / .085)
    spark = .10 * np.sin(4.0 * p) * np.exp(-t / .045)
    hit = .18 * np.sin(5.2 * p) * np.exp(-t / .012)
    return .85 * core * np.exp(-t / .185) + brass + spark + hit


_XP_VOICES = {
    "epiano": (_xp_epiano, .006),
    "harp": (_xp_harp, .004),
    "marimba": (_xp_marimba, .003),
    "balloon": (_xp_balloon, .003),
    "brass": (_xp_brass_bell, .0025),
}

# Note constants in Eb Major / Bb Major / C Minor for Daybreak's Windows XP palette.
_EB3, _AB3, _BB3 = _hz(51), _hz(56), _hz(58)
_C4, _DB4, _D4, _EB4, _F4, _GB4, _G4, _AB4, _BB4 = (
    _hz(m) for m in (60, 61, 62, 63, 65, 66, 67, 68, 70)
)
_C5, _D5, _EB5, _F5, _G5, _AB5, _BB5, _C6, _EB6 = (
    _hz(m) for m in (72, 74, 75, 77, 79, 80, 82, 84, 87)
)

# Each entry: (notes, pad_spec, room_ms)
# Each note: (onset_ms, freq_hz, dur_ms, gain, voice_name, pan)
# pad_spec: (root_hz, ratios) or None
DAYBREAK_SCORE = {
    # Welcome & Completion Fanfares (lush EbMaj9 harp + Rhodes + warm mono-coherent pad)
    "first-run": ((
        (0, _EB3, 1020, .62, "epiano", -.04),
        (0, _BB3, 980, .42, "epiano", .04),
        (24, _EB4, 520, .58, "harp", -.12),
        (112, _BB4, 500, .64, "harp", .08),
        (206, _F5, 520, .68, "harp", -.06),
        (308, _G5, 620, .74, "epiano", .10),
        (456, _EB5, 580, .82, "epiano", -.08),
        (468, _G5, 570, .72, "epiano", .09),
        (482, _BB5, 550, .64, "harp", .02),
        (560, _EB6, 490, .34, "harp", .12),
    ), (_EB3, (1.0, 1.5, 2.0, 2.5, 3.0)), 280),
    "activate": ((
        (0, _BB3, 460, .66, "epiano", -.08),
        (96, _EB4, 480, .72, "harp", .06),
        (194, _G4, 520, .74, "epiano", -.06),
        (304, _BB4, 540, .82, "epiano", .04),
        (314, _F5, 530, .64, "harp", -.10),
        (326, _G5, 520, .58, "harp", .10),
    ), (_EB3, (1.0, 1.5, 2.0, 2.5)), 260),
    "deactivate": ((
        (0, _G5, 360, .72, "epiano", .08),
        (112, _EB5, 390, .74, "harp", -.06),
        (228, _BB4, 440, .76, "epiano", .05),
        (344, _G4, 450, .72, "epiano", -.06),
        (352, _EB4, 440, .64, "epiano", .04),
    ), (_EB3, (1.0, 1.5, 2.0)), 260),
    "resumed": ((
        (0, _F4, 240, .62, "harp", -.08),
        (82, _G4, 260, .68, "epiano", .06),
        (168, _BB4, 300, .76, "harp", -.05),
        (258, _EB5, 360, .86, "epiano", .04),
        (268, _G5, 350, .64, "harp", .08),
    ), (_EB3, (1.0, 1.5, 2.0)), 240),
    "setup-ready": ((
        # Beat 1: warm foundation + sunlit harp roll into radiant Bb4 lead
        (0, _EB3, 1380, .56, "epiano", -.04),
        (12, _BB3, 1340, .38, "epiano", .04),
        (0, _EB4, 740, .52, "harp", -.10),
        (55, _G4, 780, .56, "harp", .07),
        (120, _BB4, 1050, .78, "epiano", -.04),
        # Beat 2: graceful upward leap to F5 with soft inner C5
        (380, _F5, 920, .76, "epiano", .06),
        (382, _F5, 780, .42, "harp", -.08),
        (395, _C5, 820, .42, "epiano", -.05),
        # Beat 3: subdominant sunrise shift (Ab) supporting tender Eb5
        (732, _AB3, 1080, .52, "epiano", -.05),
        (740, _EB4, 960, .44, "epiano", .04),
        (744, _EB5, 860, .80, "epiano", -.06),
        (748, _EB5, 720, .38, "harp", .08),
        # Beat 4: poignant lift to G5
        (1110, _G5, 940, .78, "epiano", .05),
        (1112, _G5, 820, .46, "harp", -.08),
        # Beat 5: grand EbMaj9 landing & long shimmering fade
        (1465, _EB3, 1260, .60, "epiano", -.03),
        (1474, _BB3, 1240, .44, "epiano", .03),
        (1480, _G4, 1220, .62, "epiano", -.06),
        (1492, _D5, 1200, .56, "epiano", .05),
        (1505, _F5, 1220, .74, "epiano", -.04),
        (1522, _BB5, 1180, .58, "harp", .08),
        (1665, _EB6, 980, .26, "harp", .10),
    ), (_EB3, (1.0, 1.5, 2.0, 2.5, 3.0)), 480),
    "scan-finished": ((
        (0, _AB4, 290, .66, "harp", -.07),
        (110, _C5, 320, .72, "harp", .07),
        (232, _BB4, 490, .66, "epiano", -.05),
        (240, _EB5, 495, .86, "epiano", .03),
        (250, _G5, 470, .64, "harp", .09),
    ), (_EB3, (1.0, 1.5, 2.0, 2.5)), 260),
    "offline-ready": ((
        (0, _BB3, 460, .74, "epiano", -.06),
        (10, _F4, 440, .58, "harp", .06),
        (238, _EB4, 520, .78, "epiano", -.04),
        (248, _BB4, 510, .70, "harp", .06),
        (262, _F5, 490, .52, "harp", -.08),
    ), (_BB3, (1.0, 1.5, 2.0)), 260),
    # Tactile Everyday UI / Device / File Sounds (short bright studio room, no heavy pad)
    "advisory": ((
        (0, _EB5, 190, .88, "balloon", -.04),
        (55, _BB5, 145, .52, "harp", .08),
    ), None, 130),
    "updated": ((
        (0, _BB4, 180, .64, "harp", -.07),
        (92, _EB5, 225, .86, "harp", .05),
        (100, _BB5, 200, .48, "harp", .10),
    ), None, 140),
    "scan-start": ((
        (0, _EB4, 180, .78, "marimba", -.08),
        (96, _BB4, 230, .88, "marimba", .06),
        (104, _EB5, 230, .46, "harp", .09),
    ), None, 150),
    "scan-stopped": ((
        (0, _BB4, 155, .80, "marimba", .07),
        (92, _EB4, 190, .88, "marimba", -.06),
    ), None, 140),
    "quarantined": ((
        (0, _G4, 125, .74, "marimba", -.07),
        (90, _D4, 135, .78, "marimba", .06),
        (186, _BB3, 220, .92, "marimba", -.02),
        (192, _F4, 200, .54, "marimba", .05),
    ), None, 140),
    "restored-file": ((
        (0, _BB3, 145, .74, "marimba", -.08),
        (82, _EB4, 155, .78, "marimba", .04),
        (164, _G4, 175, .82, "marimba", -.04),
        (246, _BB4, 210, .86, "harp", .06),
    ), None, 135),
    "report-saved": ((
        (0, _F5, 210, .82, "harp", -.04),
        (64, _C6, 235, .56, "harp", .07),
    ), None, 150),
    "disconnected": ((
        (0, _G4, 145, .80, "marimba", .07),
        (124, _EB4, 145, .84, "marimba", -.06),
        (248, _C4, 185, .92, "marimba", .02),
    ), None, 135),
    # Attention & Review Sounds (short studio room)
    "review": ((
        (0, _F4, 220, .74, "epiano", -.05),
        (6, _C5, 210, .62, "brass", .06),
        (256, _G4, 300, .80, "epiano", -.04),
        (262, _D5, 290, .68, "brass", .06),
    ), None, 145),
    "incomplete": ((
        (0, _F4, 118, .82, "marimba", -.04),
        (146, _F4, 118, .85, "marimba", .04),
        (398, _D4, 270, .86, "brass", -.04),
        (404, _AB4, 265, .72, "brass", .05),
    ), None, 140),
    "test-failed": ((
        (0, _G4, 112, .84, "marimba", -.04),
        (148, _G4, 112, .86, "marimba", .04),
        (378, _C4, 275, .90, "brass", -.03),
        (384, _GB4, 268, .74, "brass", .04),
    ), None, 140),
    # Critical Alerts — exact required pulse onset timestamps, dry centered stereo (< 0.1 dB mono loss)
    "match": ((
        (0, _C5, 96, .88, "brass", -.015),
        (0, _G4, 96, .58, "brass", .015),
        (147, _C5, 96, .90, "brass", .015),
        (147, _G4, 96, .60, "brass", -.015),
        (379, _G5, 245, .86, "brass", -.015),
        (379, _D5, 245, .58, "brass", .015),
        (379, _BB4, 245, .44, "brass", .0),
    ), None, 0),
    "protection-lost": ((
        (0, _G5, 102, .86, "brass", -.015),
        (0, _C5, 102, .60, "brass", .015),
        (152, _EB5, 102, .86, "brass", .015),
        (152, _BB4, 102, .58, "brass", -.015),
        (304, _C5, 102, .88, "brass", -.015),
        (304, _G4, 102, .60, "brass", .015),
        (551, _G4, 310, .86, "brass", -.015),
        (551, _DB4, 310, .62, "brass", .015),
    ), None, 0),
    "intrusion": ((
        (0, _G5, 88, .86, "brass", -.015),
        (0, _C5, 88, .58, "brass", .015),
        (132, _G5, 88, .90, "brass", .015),
        (132, _C5, 88, .60, "brass", -.015),
        (264, _G5, 88, .94, "brass", -.015),
        (264, _C5, 88, .62, "brass", .015),
        (523, _EB5, 100, .90, "brass", .015),
        (523, _BB4, 100, .58, "brass", -.015),
        (675, _G5, 220, .88, "brass", -.015),
        (675, _D5, 220, .58, "brass", .015),
        (675, _BB4, 220, .44, "brass", .0),
    ), None, 0),
}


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


def _xp_pad(mix, root, ratios):
    """Warm mono-coherent stereo pad beneath Daybreak's welcome and completion fanfares."""
    t = np.arange(len(mix)) / F
    total = len(mix) / F
    if total > 2.0:
        swell = attack(t, .28) * np.exp(-t / 2.25) * attack(t[::-1], .95)
        shimmer_env = attack(t, .45)
    else:
        swell = attack(t, .11) * np.exp(-t / 1.35) * attack(t[::-1], .44)
        shimmer_env = attack(t, .24)
    center = np.zeros(len(t))
    for i, r in enumerate(ratios):
        center += (.34 / (1.0 + .28 * i)) * np.sin(TAU * root * r * t)
    for channel, drift in enumerate((.9995, 1.0005)):
        phase = TAU * root * t * drift + .028 * np.sin(TAU * 4.4 * t)
        shimmer = (.09 * np.sin(2.0 * phase) + .05 * np.sin(3.0 * phase + .3)) * shimmer_env
        mix[:, channel] += .42 * swell * (center + shimmer)


def _xp_room(mix, tail):
    """Short silky studio room fed from mono so mono downmix loses < 0.5 dB."""
    t = np.arange(frames(tail)) / F
    if tail >= 400:
        env = attack(t, .026) * np.exp(-t / .165) * attack(t[::-1], .12)
        air_hz, air_decay = 5800, .12
    else:
        env = attack(t, .018) * np.exp(-t / .078) * attack(t[::-1], .048)
        air_hz, air_decay = 5600, .056
    dry = mix.mean(axis=1)
    common = np.random.default_rng(24090).standard_normal(len(t))
    for side in (0, 1):
        scatter = .85 * common + .15 * np.random.default_rng(24091 + side).standard_normal(len(t))
        air = filt(scatter, air_hz) * np.exp(-t / air_decay)
        body = filt(scatter, 2100)
        impulse = env * (air + body)
        impulse *= .14 / np.linalg.norm(impulse)
        mix[:, side] += signal.fftconvolve(dry, impulse)[:len(dry)]


def _render_daybreak(cue):
    """Render Daybreak's bespoke Windows XP multi-instrument cue."""
    notes, pad_spec, room_ms = DAYBREAK_SCORE[cue]
    urgent = cue in URGENT
    n = frames(max(start + length for start, _, length, _, _, _ in notes) + room_ms + 12)
    mix = np.zeros((n, 2))
    for start, hz, length, gain, voice_name, pan in notes:
        voice_fn, rise = _XP_VOICES[voice_name]
        t = np.arange(frames(length)) / F
        x = voice_fn(t, hz)
        if urgent:
            x *= .88 + .12 * np.cos(28 * TAU * t)
            rel = min(.020, length * .00022)
        else:
            rel = min(.068, length * .00028)
        x *= gain * attack(t, rise) * attack(t[::-1], rel)
        pos = frames(start + 4)
        mix[pos:pos + len(t)] += x[:, None] * np.array([1.0 - pan, 1.0 + pan])
    if pad_spec is not None and not urgent:
        _xp_pad(mix, pad_spec[0], pad_spec[1])
    if room_ms and not urgent:
        _xp_room(mix, room_ms)
    mix = filt(filt(mix, 86, "highpass"), 8200, order=4)
    mix *= attack(np.arange(n)[::-1] / F, .014)[:, None]
    target = -20.2 if urgent else -22.6
    if cue in ("updated", "scan-start", "report-saved", "advisory"):
        target -= 1.8
    mix *= 10 ** (min(target - loudness_window(mix), -8 - peakdb(mix)) / 20)
    down = signal.resample_poly(mix, 1, 2, axis=0, window=("kaiser", 9.0))
    return pcm16(down, 10000 + 100 * tuple(INSTRUMENTS).index("daybreak") + tuple(GESTURES).index(cue))


def effect(bank, cue):
    """Render one stereo PCM effect offline at the same sample rate as the old banks."""
    if bank == "daybreak":
        return _render_daybreak(cue)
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
