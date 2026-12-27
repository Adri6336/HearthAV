# Session 8 · Desktop appearance and sound

This protocol covers the unprivileged GTK 3 security center and desktop notification sounds.
The existing two-boot lab smoke test must pass before measuring the desktop inventory.
Run the signal tests in an offline guest, the UI checks on an isolated GTK display and the
packaging tests on a clean checkout. Keep the three kinds of evidence separate.

## Baseline and proposed mechanisms

C0 at 023b56d has one fixed skin, two audible banks and 21 desktop events.
C0 counts the fixed stylesheet as one appearance. For subsequent cycles count named
themes, audible banks, unique WAV digests and the Cartesian product of themes and
audible default banks. Count silence separately from audible choices. An inventory
is evidence of available choices only. Validate switching and persistence separately.

* H1. A six-option gallery can change window chrome, surfaces, art and navigation live.
  All six must restore on reopening, retain the original as default, leave the protection
  draft intact, and keep warning labels and actions at the same priority. Require zero
  CSS parser errors. Test at 980 × 680 and 800 × 600, with a text scaling stress pass.
* H2. Five original sound banks can cover all 21 events. Require at least 147 distinct
  stereo 16-bit, 22,050 Hz WAVs across seven audible banks, no legacy digest change,
  and a working 240-bin preview per cue. For new cues require duration 120–1,500 ms,
  peak between −28 and −5 dBFS, mono RMS between −40 and −14 dBFS, zero endpoints
  and no asset larger than 300,000 bytes. Maintain different temporal structures
  for status, review and critical cues across instruments.
* H3. Independent bank, event and level selection must allow 42 or more appearance
  and bank combinations. Require zero unexpected live playbacks in the suppression
  matrix, no preview preemption of a live alert, no arbitrary paths in settings and
  no writes to policy files. Include missing and malformed values, symlinks, FIFOs,
  hard links, unsafe permissions, an unavailable player and persistence failures.
* H4. Choice may improve appeal without harming recognition. Test this in people only.
  Predefine a within-person gain of at least 0.5 on a 7-point appeal rating, with
  at most a five percentage point drop in correct critical-response choice. Leave open
  until a consented study reports both outcomes with uncertainty.

## Measurement definitions

A WAV digest is SHA-256 over the whole decompressed file. The legacy digest hashes
the sequence of binary digests in bank and event order from C0. For normalized left
and right samples, peak is 20 log10(max abs(sample)). Mono power is the mean square
of (L + R) / 2 and level is 10 log10(power). These are digital levels. They say
nothing about device sound pressure or subjective urgency.

For selected text/background pairs use sRGB linearization at 0.04045 and
(L_lighter + 0.05) / (L_darker + 0.05). Set a design target of 4.5 for regular
text and 3 for focus boundaries. Review gradients, keyboard navigation, truncation,
warning states and reduced motion in GTK as well. See the
[design evidence](LITERATURE_REVIEW.md). A token check alone cannot establish
accessibility compliance.

Every cycle retains its measurements. Any failed gate requires a recorded revision
and a new check that extends the failing case. Host-side self-review and VM evidence
cannot substitute for an independent review or a human participant study.

## Amendment after first design review · H1b

The stakeholder found the vector studies too cartoon-like. Retire the draft
illustrations before coding the switcher. Use hand-authored Blender scenes for
six ray-traced stills. Check at least one large crop and one gallery view per
scene, alongside the original H1 criteria. Check the original material and
lighting source into the repository. No renderer, procedural scene code or 3D
library may be needed on the user's machine. A working implementation can
satisfy technical gates while aesthetic approval remains with the stakeholder.

## Amendment after C5 · H5

Keep the stored theme and artwork identifiers for the newly named Neon.
Require all 12 C5 media files to retain their hashes. Add one XP-inspired
look and a matching hand-scored bank with no imported art or system sounds.
Repeat the H1b, H2 and H3 engineering checks on seven themes, eight audible
banks, 56 live pairings, seven silent choices and 168 distinct effects.
Check four status states and the two recovery card states across the same
five GTK layouts. The human questions in H4 stay open.

### Additional checks after prototype review

Include the alert count on a selected Activity row in both warning states.
Measure the pixels with only the ink hidden, leaving the badge background
intact. At the base text size require the two gallery rows and pairing controls
to fit without scrolling. Exercise each bank and event override with the
three automatic playback levels, for both preview and live delivery.

For Daybreak, bound the loss on mono downmix at each of the four volume
settings. Compute 10 log10 of the ratio of mean channel power to mono
power, where mono is (L + R) / 2. The engineering targets are under 1 dB
for each effect and under 0.1 dB for each of the three critical cues.
These checks were added during implementation and are separate from the
original H5 criteria.

## Amendment after C6 · H6

Five themes previously enabled the window picture when the user had no
saved choice. We recorded H6 after changing that default and adding the
first regression checks, before implementing the inspector themes.

Require an absent or invalid backdrop choice to leave the window picture
off for all seven themes. Preserve an explicit choice on switch and reopen.
Apply the saved theme to the next review in the overlay and the standalone
window. Keep the active review stable. Use fixed examples for T0 through
T4 and an incomplete check. Preserve visible control markers and require
confirmation for the two highest tiers. Check compact layouts and enlarged
text. Use the existing 4.5 to 1 contrast target on sampled labels. Never
access a real clipboard or run the displayed commands in the fixture.

Repeat the guest media measurements against C6. Check inspector presentation
separately on X11 and Wayland. H4 still requires participants.
