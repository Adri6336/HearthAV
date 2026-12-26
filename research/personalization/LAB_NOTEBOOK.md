# Session 8 · Desktop appearance and sound

Designing six styles and a separate desktop Appearance page.

| KVM cycle | Themes | Banks | Events | Unique WAVs | Invalid |
| --- | ---: | ---: | ---: | ---: | ---: |
| C0 | 1 | 2 | 21 | 42 | 0 |
| C1 | 1 | 7 | 21 | 147 | 0 |
| C2 | 1 | 7 | 21 | 147 | 0 |

## H1 · Reversible desktop styles · TESTING

A scoped theme class and original artwork will enable six live styles without changing protection controls or warning meaning.

H0 — At least one style cannot be restored, masks a warning or changes a protection setting.

6/6 live switches and reopens, zero GTK CSS errors, zero protection draft changes. Check text and focus targets, a smaller viewport and larger text.

Pending.

## H2 · Original event cues · ACCEPTED

Five hand-coded timbres can cover all events while preserving the original cue libraries.

H0 — A missing, indistinguishable by bytes, out-of-range or changed legacy clip invalidates the delivery.

147 distinct WAVs, all 105 additions inside the signal bounds in the metrics spec, 147 previews and identical legacy digest.

C1 passed the file, level, duration, preview and mono pulse gates. A second build was byte-identical. Listener recognition remains untested.

## H3 · Independent appearance and sound · TESTING

Each theme can be used with every bank, with a per-event override that respects global mute, alert level and alert priority.

H0 — An override bypasses suppression, changes policy, or accepts data beyond the closed set.

At least 42 audible theme and bank combinations, zero unexpected playbacks or policy writes in the test matrix. Exercise unsafe files and unavailable playback.

Pending.

## H4 · Appeal and warning comprehension · PROPOSED

Participants will rate a personally selected combination more highly while retaining correct responses to a critical warning.

H0 — Choice fails to meet the appeal threshold or substantially lowers critical task accuracy.

With consent, compare paired appeal and task accuracy. Require at least +0.5 out of 7 and no more than a 5 percentage point drop in accuracy, with uncertainty bounds.

Pending.

## Log

- 2026-12-26T20:49:24+00:00 · init  — Verified the two-boot offline VM smoke suite. Registered appearance, sound and usability hypotheses.
- 2026-12-26T20:49:24+00:00 · cycle C0 — Measured the original interface and both shipping sound banks at 023b56d.
- 2026-12-26T20:50:36+00:00 · phase  — Implementing and measuring the desktop sound banks and theme gallery.
- 2026-12-26T20:53:43+00:00 · cycle C1 — All 147 previews and legacy digest checked in KVM. All 12 audio tests passed, including mono pulse timing and priority.
- 2026-12-26T20:53:43+00:00 · phase  — Checking independent sound settings and safe fallbacks.
- 2026-12-26T20:54:29+00:00 · verdict H2 — C1 passed the file, level, duration, preview and mono pulse gates. A second build was byte-identical. Listener recognition remains untested.
- 2026-12-26T20:56:57+00:00 · cycle C2 — The 20 KVM audio and storage tests passed, including 756 mock-player combinations and a mute during decode.
- 2026-12-26T20:56:57+00:00 · phase  — Designing six styles and a separate desktop Appearance page.
