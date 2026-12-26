# Session 8 · Desktop appearance and sound

Engineering complete. Stakeholder assessment, independent review and the proposed human study remain open.

| KVM cycle | Themes | Banks | Events | Unique WAVs | Invalid |
| --- | ---: | ---: | ---: | ---: | ---: |
| C0 | 1 | 2 | 21 | 42 | 0 |
| C1 | 1 | 7 | 21 | 147 | 0 |
| C2 | 1 | 7 | 21 | 147 | 0 |
| C3 | 6 | 7 | 21 | 147 | 0 |
| C4 | 6 | 7 | 21 | 147 | 0 |
| C5 | 6 | 7 | 21 | 147 | 0 |

## H1 · Reversible desktop styles · REVISED

A scoped theme class and original artwork will enable six live styles without changing protection controls or warning meaning.

H0 — At least one style cannot be restored, masks a warning or changes a protection setting.

6/6 live switches and reopens, zero GTK CSS errors, zero protection draft changes. Check text and focus targets, a smaller viewport and larger text.

The stakeholder rejected the illustration style at design review. Retired the three vector drafts before integration. Keep the accessibility and isolation gates.

## H1b · Physically modelled surfaces · TESTING

Original 3D stills and matching GTK materials can give all six choices a distinct identity while preserving the desktop controls.

H0 — The revised designs miss a functional gate or are still perceived as too cartoon-like.

Keep all H1 checks. Ray trace 6/6 scenes from hand-written Blender code, verify each in the real desktop and in shipping inventories. Leave subjective approval to the stakeholder.

Technical criteria met in five layouts, including 600 background measurements. Independent visual review and the stakeholder judgment of the new materials remain open.

## H2 · Original event cues · ACCEPTED

Five hand-coded timbres can cover all events while preserving the original cue libraries.

H0 — A missing, indistinguishable by bytes, out-of-range or changed legacy clip invalidates the delivery.

147 distinct WAVs, all 105 additions inside the signal bounds in the metrics spec, 147 previews and identical legacy digest.

C1 passed the file, level, duration, preview and mono pulse gates. A second build was byte-identical. Listener recognition remains untested.

## H3 · Independent appearance and sound · ACCEPTED

Each theme can be used with every bank, with a per-event override that respects global mute, alert level and alert priority.

H0 — An override bypasses suppression, changes policy, or accepts data beyond the closed set.

At least 42 audible theme and bank combinations, zero unexpected playbacks or policy writes in the test matrix. Exercise unsafe files and unavailable playback.

All 42 audible pairings and six silent cases worked in GTK. No unexpected dispatch in 756 mock decisions or changes to protection drafts. Priority was verified within one process.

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
- 2026-12-26T21:02:15+00:00 · verdict H1 — The stakeholder rejected the illustration style at design review. Retired the three vector drafts before integration. Keep the accessibility and isolation gates.
- 2026-12-26T21:02:15+00:00 · phase  — H1b · Building material studies in Blender Cycles and checking them in GTK.
- 2026-12-26T21:05:41+00:00 · event  — Verified the first replacement scene in Cycles. Disabled denoising after a black-frame control, and used a studio backdrop with a smooth luminance gradient.
- 2026-12-26T21:22:48+00:00 · event  — First GTK pass. Six scenes load in the gallery and GTK parses all rules. The X display capture helper hit a Cairo assertion on the overview, reproduced without the JPEG rules. The same page changes passed without capture. Recheck on a dedicated image surface.
- 2026-12-26T21:23:42+00:00 · event  — All 24 standard-size captures passed on a new Cairo surface. In 45 more views, the homogeneous GTK stack cut off the right edge at 800 × 600 and 125% text. Rework sizing before counting a pass.
- 2026-12-26T21:33:13+00:00 · cycle C3 — The offline guest passed 25 tests. The catalog carries 6 looks, 7 audible banks, 21 events and 42 independent pairings. The guest checked the initial stills only for envelope and uniqueness.
- 2026-12-26T21:33:13+00:00 · phase  — Checking layout, saved preferences, keyboard controls and warning hierarchy in GTK.
- 2026-12-26T21:41:31+00:00 · event  — Packaging revision. The first hermetic Debian stage caught the 7,362,701-byte C1 archive at the 4 MiB file limit. Restore the original two-bank archive, split the five additions by bank and test files against guard.MAX. Keep the integrity gate unchanged.
- 2026-12-26T21:51:17+00:00 · event  — The installer rejected the complete desktop .deb at the old 4 MiB aggregate ceiling. Separate a 12 MiB archive limit for package build and verified installation, leaving the 4 MiB per-file ceiling and checksum, inventory and staging checks intact. Add an oversize refusal regression.
- 2026-12-26T21:56:22+00:00 · event  — Four GTK layouts passed a keyboard walk, navigation with unsaved changes, rendered thumbnail and waveform pixel checks, active, review and critical fixtures, persistence and save failure recovery. All 147 WAVs decoded to an ALSA null device. No listener trials.
- 2026-12-26T21:56:22+00:00 · phase  — Validating packaging and resources. Rechecking the final stills and desktop states.
- 2026-12-26T22:01:09+00:00 · event  — The full run stopped in an existing GTK drawer test without a display. The new optional check-source.py --gtk runs the suite on private Xvfb. A host GLX driver crashed in the device-free sandbox. A software-only Xvfb run now passes the same drawer test.
- 2026-12-26T22:16:22+00:00 · event  — Real GTK measurements, five window and text configurations. At 980 × 680 the Classic critical signal reached 4.294 contrast over the old proportional glow and fell to 3.235 at 1440 × 900. Localized the glow under the portrait, then measured all 480 text backgrounds. The minimum across all 480 was 5.053. The direct GTK matrix also exercised 42 pairings and six silent cases.
- 2026-12-26T22:16:22+00:00 · event  — The full regression suite caught a change to the return type of the SVG fallback. Restored alloy.shield and wrapped it only in desktop portraits. The original fallback test passes. Added a missing Rust catalogue fixture to the temporary test tree and started a baseline comparison of non-UI failures.
- 2026-12-26T22:16:22+00:00 · phase  — Finishing the rendered artwork, staged desktop checks and baseline comparison.
- 2026-12-26T22:21:48+00:00 · event  — All six stills now render at 1600 × 640. C4 adds an inventory of the six stills and six archives. The control checkout reproduced three existing test failures. Stage the complete Rust source set for the cue and IPC tests.
- 2026-12-26T22:21:48+00:00 · cycle C4 — All 25 guest tests passed with the final six stills and split archives. Host and guest agreed on all media digests and signal measurements.
- 2026-12-26T22:21:48+00:00 · phase  — Validating the finished controls and comparing package tests to the original sources.
- 2026-12-26T22:28:59+00:00 · event  — A broader page review found the default Rescue option card unreadable with pale text on the inherited cream background. Matched the card to its theme and added 120 background checks in both selectable states. The total 600 text checks passed, minimum 5.053. Switched light critical panels to a rose tint and added a status edge to separate the warning from Tangerine.
- 2026-12-26T22:28:59+00:00 · cycle C5 — All 26 guest tests passed, including a malformed sound pack at full volume. Media digests and all signal ranges matched C4.
- 2026-12-26T22:28:59+00:00 · event  — Exported six editable Blender projects. Verified each can reopen with automatic scripts disabled, without linked assets, then rendered six low-sample test frames. Only the original 1600 × 640 JPEGs ship with the desktop.
- 2026-12-26T22:29:43+00:00 · phase  — Documenting the rendering and control experiments, technical limits and proposed participant study.
- 2026-12-26T22:35:24+00:00 · event  — The isolated 25b5606 checkout passed 182 desktop and 21 packaging tests. The full candidate suite ran 2,254 tests and the matched control ran 2,230. The same three assertions failed and nine tests were skipped in both. The installer and portable layouts each loaded 147 WAVs and the six looks.
- 2026-12-26T22:35:24+00:00 · verdict H1b — Technical criteria met in five layouts, including 600 background measurements. Independent visual review and the stakeholder judgment of the new materials remain open.
- 2026-12-26T22:35:24+00:00 · verdict H3 — All 42 audible pairings and six silent cases worked in GTK. No unexpected dispatch in 756 mock decisions or changes to protection drafts. Priority was verified within one process.
- 2026-12-26T22:35:25+00:00 · phase  — Verifying the final branch, research records and documentation.
- 2026-12-26T22:36:32+00:00 · event  — Both checkouts passed all 31 documentation tests and the seven-ledger drift check. Verified 3,273 local links, the live viewer and each of the six temporary-profile launch choices. Verified 71 local links in the design and evidence documents separately.
- 2026-12-26T22:36:32+00:00 · finish  — Engineering complete. Stakeholder assessment, independent review and the proposed human study remain open.
