# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild Orbit, the full First Light installation score (NumPy and SciPy).
The input is entirely musical instructions. No recorded voices or impulses.
"""
import argparse
import wave

import numpy as np
from scipy import signal
import synthesize as fl

SR = fl.F
TAU = 2 * np.pi


def size(s):
    return round(s * SR)


def pitch(note):
    if isinstance(note, (int, float)):
        return note
    return (1+int(note[-1]))*12 + [0, 2, 4, 5, 7, 9, 11]["CDEFGAB".index(note[0])] + note.count('#')-note.count('b')


def hz(n):
    return 440. * 2**((pitch(n)-69)/12)


def ease(u):
    return .5 - .5 * np.cos(np.pi * np.clip(u, 0, 1))


def amp(t, onset, decay):
    return ease(t/onset)*ease((t[-1]-t)/decay)

# Four continuously interpolated vowel spectra. Each row contains the first
# three broad formants. A fourth high, quiet band adds a little breathiness.
VOWELS = np.array([[330, 785, 2230], [470, 920, 2410],
                   [725, 1150, 2620], [525, 1760, 2510]], dtype=float)


def sing(t, line, shape, rng, glide, detune):
    """One legato virtual singer. line contains (start in seconds, MIDI pitch)."""
    # Use an envelope control rate around 220 Hz and audio-rate phase.
    ct = np.linspace(0, t[-1], max(4, round(t[-1]*220)))
    tone = np.full_like(ct, float(line[0][1]))
    stress = np.ones_like(ct)
    for (_, prev), (at, note) in zip(line, line[1:]):
        shift = ease((ct-at)/glide + .66)
        tone += (note-prev)*shift
        stress -= .125 * np.exp(-((ct-at+.025)/.058)**2)
    tone += detune*.01 - rng.uniform(.10, .29)*np.exp(-ct/.053)
    # Slow vibrato arrives after the note speaks. Each singer has independent drift.
    lfo = TAU*rng.uniform(4.1, 5.05)*ct + rng.uniform(-2, 2)
    tone += rng.uniform(.028, .054)*np.sin(lfo+.33*np.sin(ct*4))*ease((ct-.12)/.42)
    tone += .019*np.sin(6.7*ct + rng.random()*TAU)
    f = 440 * 2**((tone-69)/12)
    phase = np.cumsum(np.interp(t, ct, f))*TAU/SR + rng.uniform(-1., 1.)
    mouth = np.interp(ct/t[-1], [k[0] for k in shape], [k[1] for k in shape])
    formants = np.array([np.interp(mouth, np.arange(4), row) for row in VOWELS.T])
    formants *= rng.uniform(.965, 1.037)
    y = np.zeros_like(t)
    # Harmonics are shaped by mouth position, independent of sung pitch.
    harmonics = np.arange(1, min(33, int(6900/np.max(f))+1))
    spec = []
    for k in harmonics:
        freq = f*k
        gain = .66/k**1.44
        for (weight, width), fc in zip(((.62, 151), (.35, 190), (.115, 265)), formants):
            gain += weight*np.exp(-.5*((freq-fc)/width)**2) * (2./(k+1))**.63
        gain += .033 * np.exp(-.5*((freq-3430)/300)**2) / k**.35
        spec.append(gain)
    spec = np.array(spec)
    spec /= np.sqrt(np.sum(spec**2, axis=0))
    for k, curve in zip(harmonics, spec):
        y += np.interp(t, ct, curve)*np.sin(phase*k + .13*np.sin(k*1.7))
    y *= np.interp(t, ct, stress) * (1+.032*np.sin(3.8*t+.75))
    return y

SHAPES = {
    'oh': [(0, .2), (.23, .93), (.67, 1.14), (1, .11)],
    'air': [(0, 2.64), (.32, 2.2), (.69, 1.3), (1, 0)],
    'oo': [(0, 0), (.4, .48), (.74, .25), (1, .03)],
}


def space(rt, seed):
    rng = np.random.default_rng(seed)
    t = np.arange(size(rt*1.05))/SR
    result = []
    for c in (-1, 1):
        white = rng.normal(size=t.shape)
        dark = fl.filt(white, [195, 2780], 'bandpass')*np.exp(-6.91*t/rt)
        edge = fl.filt(white, [2800, 6800], 'bandpass')*np.exp(-12.4*t/rt)
        diff = (dark+.48*edge)*ease((t-.017)/.044)
        diff *= .84/np.linalg.norm(diff)
        for at, gain in ((.014, .28), (.024, -.22), (.037, .24), (.055, .19), (.072, -.14), (.096, .13)):
            diff[size(at+c*rng.uniform(-.004, .004))] += gain
        result.append(diff)
    return np.stack(result, axis=1)


class Studio:
    def __init__(self, length, seed, rt, wet, delay=None):
        self.mix = np.zeros((size(length), 2))
        self.rng = np.random.default_rng(20011105+seed)
        self.room = space(rt, 1987+seed)
        self.wet = wet
        self.delay = delay

    def put(self, at, y, gain, pan):
        start = size(at)
        if start + len(y) > len(self.mix):
            raise ValueError(f'Note exceeds score by {(start+len(y)-len(self.mix))/SR:.3f}s at {at}')
        self.mix[start:start+len(y)] += y[:, None]*gain*np.sqrt([1-pan, 1+pan])

    def voice(self, at, dur, notes, g=.45, pan=0., vowel='oo', onset=.123, release=.52,
              glide=.125, spread=.29):
        if isinstance(notes, str):
            notes = [(0, notes)]
        line = [(t, pitch(p)) for t, p in notes]
        assert all(0 <= a < dur-release*.25 for a, _ in line)
        t = np.arange(size(dur))/SR
        envelope = amp(t, onset, release)
        envelope *= .92+.08*np.cos(3.7*t+.25)
        for cents, volume, side in ((0, .72, 0), (-5.7, .29, -spread), (6.2, .245, spread)):
            tone = sing(t, line, SHAPES[vowel], self.rng, glide, cents)
            self.put(at, tone*envelope, g*volume, pan+side)
        breath = fl.noise(t, self.rng, 1440, 4780)
        self.put(at, breath*envelope*(.012+.055*np.exp(-t/.11)), g, pan)

    def choir(self, at, dur, pitches, g, vowel='oh', rise=.29, release=.65):
        chord = pitches.split()
        for j, (note, pan) in enumerate(zip(chord, np.linspace(-.38, .38, len(chord)))):
            d = j*.017
            self.voice(at+d, dur-d, note, g*(.91**j), pan, vowel, rise, release, spread=.245)

    def key(self, at, note, dur, g, timbre='key', pan=0., bend=0):
        t = np.arange(size(dur))/SR
        p = fl.oscill(t, hz(note), bend, .046)
        r = self.rng
        if timbre in ('key', 'body', 'pad'):
            k = {'key':'t', 'body':'b', 'pad':'h'}[timbre]
            y = fl.key(5, t, hz(note), k, bend, 0, r)
        elif timbre == 'bell':
            # A restrained FM glass attack, followed by the two slowly beating tines.
            y = np.sin(p+.57*np.sin(2.003*p)*np.exp(-t/.061))*np.exp(-t/.43)
            for harmonic, gain, d in ((1.003, .34, .34), (2.005, .26, .158), (2.756, .102, .086),
                                    (3.999, .084, .135), (5.19, .045, .058)):
                if harmonic * hz(note) < 7600:
                    y += gain*np.sin(p*harmonic)*np.exp(-t/d)
            y *= amp(t, .005, dur*.38)
        elif timbre == 'bass':
            y = (np.sin(p)+.30*np.sin(2*p)*np.exp(-t/.68)+.13*np.sin(3*p)*np.exp(-t/.32))
            y *= amp(t, .037, dur*.46)*(.28+.72*np.exp(-t/.44))
        elif timbre == 'reverse':
            y = (np.sin(p)+.43*np.sin(p*2.002)+.21*np.sin(p*.996))*np.exp((t-dur)/(.27*dur))
            y *= amp(t, .11, .042)
        else:
            raise ValueError(timbre)
        self.put(at, y, g, pan)

    def roll(self, at, step, notes, dur, g, tone='key', width=.27, slope=.94):
        pitches = notes.split()
        for i, (note, pan) in enumerate(zip(pitches, np.linspace(-width, width, len(pitches)))):
            self.key(at+step*i, note, dur, g*slope**i, tone, pan)

    def air(self, at, dur, g=.027, up=True):
        t = np.arange(size(dur))/SR
        z = fl.noise(t, self.rng, 540, 3910)
        # The wash follows the gesture without introducing a second melody.
        curve = t/dur if up else (1-t/dur)
        self.put(at, z*amp(t, .39*dur, .54*dur)*(.44+.56*curve), g, .14 if up else -.14)

    def render(self):
        y = self.mix
        center = y.mean(axis=1)
        for i in range(2):
            y[:, i] += self.wet*signal.fftconvolve(center, self.room[:, i])[:len(y)]
            if self.delay:
                a, b, amount=self.delay
                for at, m in (([a, b][i], amount), (a+b, amount*.42)):
                    k = size(at)
                    y[k:, i] += m*center[:-k]
        y = fl.filt(y, 65, 'highpass')
        y = fl.filt(y, 6610, order=4)
        y = fl.filt(np.tanh(.53*y), 43, 'highpass')
        t = np.arange(len(y))/SR
        y *= amp(t, .003, .255)[:, None]
        return y


def orbit():
    # Open fifths and an added sharp fourth in a slow, luminous sweep.
    s = Studio(5.83, 6, 1.846, .338, (.172, .294, .141))
    land, end = (.847, 3.083)
    s.key(.013, 'B3', land, .363, 'reverse', -.31, bend=-.47)
    s.key(.078, 'F#4', land-.037, .32, 'reverse', .223)
    s.key(.008, 'B4', .991, .246, 'key', 0.)
    s.air(.015, land+.247, .037)
    s.voice(.057, land+.577, 'E4', .246, -.21, 'oo', .231, .363)
    s.key(land, 'E3', 1.34, .724, 'body')
    s.roll(land+.025, .085, 'B3 F#4 B4', 1.221, .39, 'key', .41)
    lead = [(0, 'F#4'), (.392, 'G#4'), (end-land+.046, 'B4')]
    s.voice(land-.079, end-land+1.489, lead, .315, .087, 'air', .252, .91, .186)
    s.key(1.618, 'A#4', .941, .186, 'bell', .19)
    s.key(1.875, 'E5', 1.16, .162, 'bell', .354)
    s.key(2.307, 'F#5', .963, .18, 'key', -.192)
    s.voice(1.69, 1.748, [(0, 'B3'), (.626, 'C#4'), (1.212, 'B3')], .231, -.104, 'oo', .328, .501, .19)
    s.key(end-.435, 'G#4', .464, .156, 'reverse', -.27)
    s.key(end, 'E3', 2.01, .601, 'bass')
    s.key(end, 'E5', 1.21, .405, 'bell', .038)
    s.roll(end+.03, .049, 'B3 E4 G#4 B4', 1.19, .271, 'pad')
    s.choir(end-.163, 2.361, 'E4 G#4 F#5', .175, 'oh', .285, 1.09)
    s.air(end, .78, .015, False)
    return s.render()


def build(output):
    stereo = signal.resample_poly(orbit(), 1, 2, axis=0, window=("kaiser", 9.0))
    # Original mastering pass from -13.5 to -24.7 LUFS, with fixed dither.
    frames = fl.pcm16(stereo * 10**((-24.7 + 13.5) / 20), seed=6 * 2001)
    with wave.open(str(output), "wb") as stream:
        stream.setparams((2, 2, fl.R, len(frames), "NONE", ""))
        stream.writeframes(frames.tobytes())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", help="Destination WAV file")
    build(parser.parse_args().output)
