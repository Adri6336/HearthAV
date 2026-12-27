# Session 8 results · Desktop appearance and sound

**Branch candidate** · 26–27 December 2026 · `codex/hearth-personalization-research`
from `023b56d`. [Design paper](../papers/2026-12-26_HEARTHAV_DESKTOP_PERSONALIZATION.md)
· [Operating guide](../../HearthAV/docs/guides/APPEARANCE.md) ·
[Evidence review](LITERATURE_REVIEW.md) · [Notebook](LAB_NOTEBOOK.md)

## Try it without changing a profile

From the repository root, open the tracker or start the production Appearance
panel in a temporary home. The viewer's **Try themes and sounds…** button opens
the second command. Neither command runs a scanner. Preview audio requires an
explicit click. The demo discards its preferences when closed.

```sh
python3 -IB research/personalization/gui/viewer.py
python3 -IB research/personalization/gui/preview.py --theme xp
```

GTK 3 and PyGObject are required. Use `--theme neon` for the chrome theme.
Previous `--theme y2k` commands also work. Use `--theme aero` for the water droplets.
In the actual desktop go to **Tools → Appearance**. Appearance and its sounds
save per user even with an unsaved protection draft. The original shield and
silence are available independently of the selected theme.

| Frutiger Aero | Desktop 98 |
| --- | --- |
| [![Aero overview](reports/aero-active.png)](reports/aero-active.png) | [![Desktop 98 overview](reports/desk98-active.png)](reports/desk98-active.png) |

All overview images in this report use simulated test data. Compare
[manual mode](reports/hifi-manual.png) with a
[critical failure](reports/tangerine-critical.png).
[Listen to five versions of Scan finished](reports/scan-finished.wav)
in the order Dew Drop, Pixel Flash, Dial Tone, Jelly Keys and Silver Disc.

## Bash inspector gallery

**27 December 2026 · H6.** The **Use as background** checkbox starts clear for
every theme. An explicit choice still travels with the user across themes and
restarts. Artwork remains available in the status panel and preview. Earlier
screenshots with a window picture illustrate the opt-in appearance.

[![The same sample review in seven themes](../../HearthAV/docs/images/HearthAV-Inspector-Themes.png)](../../HearthAV/docs/images/HearthAV-Inspector-Themes.png)

The Bash inspector uses the saved theme when the next review opens, including
in the standalone window. An open review keeps its colors. The inspector
leaves the picture out of the command area and preserves the warning colors,
verdict text, line-break markers and confirmation steps. The [design review](../papers/2026-12-26_HEARTHAV_DESKTOP_PERSONALIZATION.md#moving-the-theme-into-command-review)
describes the contrast adjustment.

### What we checked in C7

- On X11 and Wayland we supplied six fixed verdicts for each of seven themes.
  We checked the same sample per verdict across themes, including the
  incomplete review. The fixture never read a clipboard or ran the displayed
  commands. These are tests of the presentation. Detection accuracy, user
  appeal and comprehension need separate evidence.
- On each display we sampled 574 text labels in the embedded inspector and
  35 in the standalone window. The lowest measured contrast for the embedded
  labels was 5.524 to 1 on both displays. See the [GTK record](reports/inspector-gtk.txt).
  We also checked high-risk copy confirmation, a simulated clipboard clear
  failure, certificate and impact warnings, long text pagination, a 540-pixel
  window and 150% text.
- The new default left the preference file absent. We checked a pinned picture,
  explicit opt-in, a restart, returning from the shield and an invalid choice.
  All 186 desktop tests passed. Both staged layouts loaded the seven themes,
  standalone inspectors and all 168 sounds. The 29 guest tests passed. The
  C7 and C6 media measurement files were byte-identical.
- We compared the 42 full-resolution PNGs with the embedded images and ZIP
  entries. All three sets matched byte for byte. In WebKitGTK we checked the
  gallery, pair comparison, zoom and verdict selection at widths from 320 to
  1,460 pixels.

### C7 source comparison

The candidate at `fd0463a` passed its native build, package checks and ClamAV
self-test with daily definitions 28222. The full GTK source suite ran 2,258
tests. Of these, 2,245 passed, nine were skipped and four failed. The same
four tests and assertions failed in the [C6 run](#c6-source-comparison).
The elapsed-time check took 300.9 ms against a 150 ms limit, compared with
246.2 ms in C6. No test limit changed. The previous source run used
`74a14bb`, which has the same runtime, packaging and tests as the C7 starting
revision `f114577`.

The five console layouts reproduced the C6 contrast report on Wayland. For
the inspector, Aero and Luna XP gave slightly different measurements between
display protocols. All sampled labels passed the 4.5 to 1 target. The seven
research checks and the 31 documentation tests passed. The documentation
tests ran in both the working directory and the isolated checkout.

### Rebuild the gallery

Run from the repository root with the [desktop test prerequisites](#reproduce-the-current-checks)
and the PangoCairo and Rsvg GI bindings. The contact sheet uses Inter. The
output folder holds the offline viewer, a comparison sheet and a ZIP sorted
by theme.

```sh
out=$(mktemp -d)
xvfb-run -a -s '-screen 0 1600x1000x24 -nolisten tcp' \
  env GTK_THEME=Adwaita GDK_BACKEND=x11 NO_AT_BRIDGE=1 G_DEBUG=fatal-criticals \
  python3 -IB HearthAV/tests/desktop_ui/inspector_review.py --contrast --capture "$out/frames"
python3 -IB research/personalization/scripts/inspector_gallery.py "$out/frames" \
  --html "$out/gallery.html" --sheet "$out/themes.png" --zip "$out/inspector.zip"
python3 -IB research/personalization/scripts/review_wayland.py --inspector
```

The last command repeats the inspector checks with a private Weston display.
The viewer and PNGs work offline without the test environment.

## H5 · Luna XP and Neon

The seventh theme pairs a new [meadow](../../HearthAV/system/scene-xp.jpg)
with a separate [Daybreak listening sample](reports/daybreak.wav). The sample
contains first launch, protection activated, scan started and scan finished.
The alert system keeps its existing event triggers. The first launch cue can
be heard on demand. Selecting the theme neither plays a sound nor changes
the main instrument.

Neon is the public name for the existing chrome skin. The original key
`y2k` still selects both the theme and the pinned picture. The application
does not rewrite settings or migrate private files. A GTK regression opens
a saved profile using both keys, a different bank, silent playback and
individual event overrides. Keyboard focus reaches all seven tiles on two
rows. The meadow occupies two columns to retain the whole horizon.

| [Luna XP](reports/xp-active.png) · simulated Overview | [Neon](reports/neon-themes.png) · gallery |
| --- | --- |
| ![Luna XP with a simulated active monitor](reports/xp-active.png) | ![Chrome Neon theme and the new landscape](reports/neon-themes.png) |

### C6 results

Guest kernel 6.8.0-163-generic passed 28 tests. The guest and host inventory,
signal results and hashes agreed. C6 retained every one of the 12 C5 media
files byte for byte. The only additions to that inventory were a 408,519-byte
JPEG and a 1,163,883-byte archive. The seven desktop stills total 2,310,491 bytes.
The 168 distinct WAVs cover eight banks and 21 events. All passed ALSA null
device decoding. They include all 147 earlier clips.

| Daybreak measurement | Range |
| --- | ---: |
| Duration | 409 to 1,483 ms |
| Peak | −18.04 to −11.56 dBFS |
| Mono RMS | −30.42 to −23.45 dBFS |
| Mono loss, critical cues | 0.0037 to 0.0050 dB |
| Mono loss, other cues | 0.1735 to 0.7718 dB |

The mono loss measurements include all four output levels. Every critical
attack and the gap before it were checked against the rendered mono signal.
We shortened room tails for routine chimes after reviewing the first samples.
Welcome and completion sounds retain the longer release. See the
[instrument design](../../HearthAV/system/sound_design/README.md) and
[evidence for testing timbre](LITERATURE_REVIEW.md). No measurements here
establish perceptual equivalence, brand recognition or listening comfort.

The [five GTK layouts](reports/luna-gtk.txt) covered 560 status labels, 140
offline recovery labels and 70 selected alert counts. Hiding only the glyphs
in the test retained the badge background. The lowest sampled ratio was
5.053 to 1 across the seven themes and 6.874 to 1 within Luna XP. The selected
attention count had been 1.11 to 1. The revised XP counts were at least
7.542 to 1. Both warning states retained their words, controls and symbols.
Additional tests of Neon and Luna XP over Adwaita Dark, Pop Dark and High
Contrast passed on this host. These samples cover a subset of the interface.

The [Wayland harness](scripts/review_wayland.py) repeated the five layouts
with GTK 3 and Weston 9.0.0. A plain headless Weston instance provided no
keyboard seat. We ran the compositor on a private Xvfb screen and removed
the X display from the GTK clients. The probe identified a Wayland
connection. The resulting 151 lines of measurements and interaction checks
matched [the X11 record](reports/luna-gtk.txt) byte for byte. This repeats
the same 770 samples under two display protocols. These were virtual
displays on one host, with the same fonts and GTK theme. Neither run
assesses physical monitors, assistive technology or listener perception.

GTK exercised all 56 audible main pairings and seven silent cases. The
expanded dispatch test checked 11,340 decisions with a mocked player, crossing
21 events, three levels, nine main choices including silence, ten override
choices, and manual versus automatic playback. No real warnings were issued.
After the first keyboard pass we added a vertical fit check at 800 × 600 and
a check for the simulated scan percentage when changing themes.

All 184 desktop tests passed with GTK enabled. The viewer and temporary
profiles opened for all seven names and the previous chrome alias. Luna XP
and Neon also passed a separate run at 2× GDK scale on a virtual display.
The [resident memory trace](reports/luna-rss.csv) for all seven themes
recorded 138,956 KiB for Overview and 146,460 KiB for the first gallery.
The last five of six passes through the gallery ranged from 181,808 to
181,828 KiB. These samples include the test harness and shared mappings.
They describe one process on this host.

Both the installed and portable layouts loaded all 168 effects and seven
paired waveforms. The 21 package and source bundle tests passed. Repeat builds
with the checkout's prebuilt helpers matched at 11,895,088 bytes, within the
12 MiB ceiling. The isolated source harness builds its own native helpers.
No package was installed.

The [media checks](scripts/test_media.py) compare the current files with the
last guest measurement, compare the C5 and C6 inventories and reconstruct the
listening sample from the four shipped cues. All three checks passed, as did
the four synthetic tests for the study analysis. The 31 documentation checks
passed in both the working directory and the isolated candidate checkout.

### C6 source comparison

The isolated source checkout at `74a14bb` passed the native build, package
checks and scanner self-test with signed daily definitions 28222. The
`check-source.py --gtk` harness ran 2,256 tests. Of these, 2,243 passed, nine
were skipped and four failed. These counts include many of the focused tests
above. The three assertions listed in the [earlier comparison](#control-comparison)
failed again. In addition, the elapsed-time assertion in
`test_h2b_out_of_corpus_non_cli_precision_and_redos_bounds` measured 246.2 ms
against its 150 ms limit.

We repeated the full suite on an unmodified archive of the immediately
preceding commit. The same four tests failed with the same assertions. Only
the elapsed time in the timing assertion differed. It measured 247.8 ms in
the control. Neither full run was green.

| Source revision | Ran | Passed | Skipped | Failed |
| --- | ---: | ---: | ---: | ---: |
| Before the change, `1dc72ea` | 2,254 | 2,241 | 9 | 4 |
| Neon and Luna XP, `74a14bb` | 2,256 | 2,243 | 9 | 4 |

The two checkouts had byte-identical HearthShell sources and tests.
Five isolated repeats per checkout exceeded 150 ms in both groups. The first
failing measurement per run ranged from 251.3 to 266.5 ms before the change
and 245.7 to 298.5 ms after it. These sequential repeats do not establish a
cause or a performance effect. We left the time limit and test code untouched.

The [amendment](DEFENSE_METRICS_SPEC.md) followed the first six guest runs.
The original H1–H4 results and failure comparisons below are preserved as
the control for the extension.

## C0–C5 · Decisions against the original criteria

The [metrics specification](DEFENSE_METRICS_SPEC.md) and
[baseline record](state/benchmarks.json) distinguish appearance, signal,
storage and participant outcomes.

| Question | Result | Limit |
| --- | --- | --- |
| H1, live styles | Revised after the stakeholder rejected the vector studies. | The three drafts were retired before integration. |
| H1b, material and lighting revision | Six authored Blender scenes, six live switches and reopens in each of five layouts. All technical checks passed. | The stakeholder's assessment of the new aesthetic is open. |
| H2, sound design | 105 original effects plus 42 unchanged legacy clips. All 147 distinct decoded WAVs produced 240-bin previews. | A waveform or a distinct checksum cannot prove listener recognition. |
| H3, independent choices | All 42 audible pairings and six silent cases worked in the live panel. All 756 mock playback decisions agreed with the expected behavior. | Alert and preview priority is coordinated within a single process. Device mixing across processes was outside this check. |
| H4, appeal and correct action | [Study and analysis plan](STUDY_PROTOCOL.md) ready. Four synthetic arithmetic and validation tests passed. | No participants, preference estimates, detection measurements or adoption claims. |

Independent read-only review is pending. The checks below are by the implementer.
This branch is a candidate for review. No signed release has been replaced.

## First six guest cycles

The [existing KVM lab](../../HearthAV/tests/vm/hearthshell_vm_lab/README.md)
passed its two-boot smoke check. We used the guest for deterministic file, media,
audio and preference tests. GTK was exercised separately on the host. C0 counts
the original fixed stylesheet as one look. Silent is excluded from the bank count.

| Cycle | Observation | What changed next |
| --- | --- | --- |
| C0 | 1 look, 2 banks, 21 events, 42 files | Record legacy digests before adding cues. |
| C1 | 7 banks and 147 clips. 12 audio tests passed. | Separate the instrument from per-event choices. |
| C2 | 20 tests passed, including a mute while decoding. | Integrate the six designs. |
| C3 | 25 tests passed. Six initial JPEGs and 42 possible pairings. | Replace proofs with full renders. Split the sound payload after packaging checks. |
| C4 | 25 tests passed. Host and guest agreed on final media hashes and signal ranges. | Review all pages and extend damaged archive tests. |
| C5 | 26 tests passed, identical media to C4. | Keep the measurements for independent review. |

New effects use 16-bit stereo PCM at 22,050 Hz. The following ranges are minima
and maxima across 21 events per bank. Each new clip has zero samples at both
ends. The three critical attack patterns survived summing to mono in every bank.

| Bank | Length, ms | Peak, dBFS | Mono RMS, dBFS |
| --- | ---: | ---: | ---: |
| Dew Drop | 341–1,215 | −18.71 to −12.12 | −30.30 to −23.56 |
| Pixel Flash | 298–1,172 | −15.48 to −8.23 | −29.96 to −23.42 |
| Dial Tone | 263–1,137 | −18.67 to −10.98 | −29.21 to −23.07 |
| Jelly Keys | 309–1,183 | −16.36 to −8.98 | −29.90 to −23.27 |
| Silver Disc | 296–1,170 | −15.27 to −8.00 | −29.75 to −23.72 |

A second build matched all six archives and the listening sample byte for byte
on Python 3.10.12, NumPy 2.2.6, SciPy 1.15.3 and zlib 1.2.11. ALSA decoded
147 clips to the null device. No physical loudness, audibility or playback
latency was measured. [Waveform and playback checks](../../HearthAV/tests/desktop_ui/test_sound_design.py)
and [preference checks](../../HearthAV/tests/desktop_ui/test_desktop_choices.py)
include damaged data, denied saves, untrusted settings, per-event overrides,
muting, a missing player and stable legacy files.

## C0–C5 · Design review and resources

The [scene scripts](../../HearthAV/system/theme_design/README.md) contain all
models, materials, camera settings, lights and composition. We used Blender
3.0.1 and CPU Cycles. A denoising trial produced black output. We disabled it
and checked the final stills at full resolution and gallery size. The host
reported missing Filmic color configuration, so the scripts specify Standard.
The final MiniDiscs use a soft roll-off on bright reflections. Six editable
projects reopened without linked assets or script execution and rendered at
reduced resolution. The app uses only six JPEGs totaling 1,901,972 bytes.

The [GTK review](reports/gtk-review.txt) exercised 800 × 600, 980 × 680 and
1440 × 900 at normal text size, 980 × 680 at 125%, and 1280 × 800 at 150%.
It checked draft preservation, selection and keyboard focus, CSS parsing,
image and waveform display, failure recovery and restoration. The five runs
sampled 480 status labels and 120 offline recovery labels. The lowest computed
ratio against actual background pixels was 5.053 to 1. Earlier failures and
fixes are recorded in the [paper](../papers/2026-12-26_HEARTHAV_DESKTOP_PERSONALIZATION.md).
Additional GTK runs under Adwaita dark and HighContrast passed. This is a sample
on Xvfb, with animations disabled. It cannot establish full accessibility,
Wayland behavior, hardware scaling, color perception or screen-reader usability.

Loading every full picture into CSS at startup was wasteful. GTK now loads
only the current full scene and decodes smaller thumbnails on first display.
One [resident memory trace](reports/gtk-rss.csv) recorded 138,660 KiB at
Overview, 144,840 at the gallery, 176,040 after a first pass through all themes
and 176,528 after six. This includes the Python test harness, mocked desktop,
GTK and shared mappings. It is a diagnostic observation on one host.

## C0–C5 · Shipping and verification

The original 7,362,701-byte combined sound archive exceeded the 4 MiB integrity
limit. The original `voices.zip` is now byte-identical to C0. Five companion
archives each occupy less than 1 MiB. Installed files keep the same integrity
limit. The compressed Debian package has a separate 12 MiB upper bound shared
by the builder and installer. Checksum, content and oversize refusal tests passed.
A package made with the checkout's prebuilt native helpers was 10,321,460 bytes.
Two repeat builds matched exactly. The source harness rebuilds native helpers
and can produce a different digest.

Both flat layouts loaded six themes, their paired waveforms and all 147 WAVs
on an isolated GTK display. The installed path was mounted in a private
namespace. The setup bundle matched the desktop files byte for byte. The
Rescue builder includes the small preference helper and its original two-bank
archive. We did not install a package, build a Rescue ISO or change system services.

### Control comparison

We tested the code at `25b5606` in a separate checkout without unrelated local
edits. The host ran Pop!_OS 22.04, Python 3.10.12 and GTK 3.24.33. All 182 desktop
tests passed with the GTK checks enabled. All 21 source bundle and package
tests passed. All 31 documentation checks passed in each checkout after
registration. These suites overlap the larger run below. The research viewer
and six temporary-profile launch checks also passed on an isolated display.

The full source checks used the same `check-source.py --gtk` harness on both
trees. The control used the original `023b56d` sources with that harness and its
regenerated ledgers. The harness copies Rust sources for catalogue and IPC
consistency tests. It starts a private Xvfb display for the tests without GLX.
Neither run compiled the Rust workspace. We used a network-isolated namespace
and a read-only, disposable ClamAV database. The host daily database was build
28219 from 22 December, past the project's 72-hour freshness check. FreshClam
verified build 28222 from 26 December in a separate directory. Both source
trees passed the native build, package validation and scanner self-test there.
The host definitions were left untouched.

| Source suite | Ran | Passed | Skipped | Failed |
| --- | ---: | ---: | ---: | ---: |
| Control | 2,230 | 2,218 | 9 | 3 |
| Candidate | 2,254 | 2,242 | 9 | 3 |

The following failures and assertion messages matched in both runs. The full
suite remains red. No test expectations or detection rules were changed to
obtain this comparison.

* `immune.test_v2_runtime_immune.TestV2055DeceptionHardening.test_interpreter_wrapper_spoofing_blocked_for_duplicity_and_timeshift`
  expected a positive result and observed false.
* `monitoring.test_behavior_immunity.Correlation.test_short_tcp_observation_in_next_batch_of_180_processes`
  expected a callback without the additional context argument.
* `scanning.tests.Case.test_rules` expected a rule result and received an empty list.

Earlier runs also exposed a timing-sensitive HearthShell test under CPU load,
a missing source fixture and a change in the fallback image widget. The timing
test passed in the comparison runs. We supplied the workspace source fixtures
and restored the original shield function for the other callers.

## Reproduce the current checks

The commands assume an ordinary user, a prepared KVM lab, GTK 3, Xvfb, xauth,
Pycairo with the GI bridge, ALSA tools, the project's build dependencies and
current ClamAV data. Run from the repository root. The desktop review mocks
scanner and service calls and uses a temporary home. Avoid pointing tests at
a real desktop.

```sh
lab=HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py
out=$(mktemp -d)
python3 -B "$lab" smoke
python3 -B "$lab" exec --json --out-dir "$out/guest" --cmd \
 'python3 -B research/personalization/scripts/measure.py > /out/signals.json && python3 -B -m unittest HearthAV/tests/desktop_ui/test_sound_design.py HearthAV/tests/desktop_ui/test_desktop_choices.py HearthAV.tests.desktop_ui.test_alloy.Audio HearthAV/tests/desktop_ui/test_desktop_themes.py'
python3 -IB research/personalization/scripts/measure.py > "$out/host.json"
python3 -IB research/personalization/scripts/sample.py --daybreak --output "$out/daybreak.wav" --check-alsa
cmp "$out/daybreak.wav" research/personalization/reports/daybreak.wav
python3 -B -m unittest discover -s research/personalization/scripts -p 'test_*.py'
python3 -B HearthAV/tools/gen_docs.py --check
python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'
python3 -B HearthAV/packaging/check-source.py --gtk
```

The final command accepts a directory of unpacked development headers as its
optional positional argument. To review the controls separately, use the following.

```sh
review=HearthAV/tests/desktop_ui/appearance_review.py
xvfb-run -a -s '-screen 0 1600x1000x24 -nolisten tcp -extension GLX' \
  env HEARTHAV_GTK_TESTS=1 GTK_THEME=Adwaita GDK_BACKEND=x11 \
  python3 -B -m unittest discover -s HearthAV/tests/desktop_ui -p 'test*.py'
xvfb-run -a python3 -IB "$review" --contrast
xvfb-run -a -s '-screen 0 2560x1600x24 -nolisten tcp' \
  env GDK_SCALE=2 python3 -IB "$review" --contrast --size 1024 720 --themes xp y2k
xvfb-run -a python3 -IB "$review" --profile
xvfb-run -a python3 -IB "$review" --capture "$out/frames" \
  --pages themes sounds active manual attention critical
```

The [Wayland review](scripts/review_wayland.py) uses Weston with its X11
backend. The script starts Xvfb for the compositor's keyboard and screen.
GTK itself has no X display and must identify its connection as Wayland.
The script opens both previews with audio suppressed and runs the five
layouts. The first line of standard output identifies the display and GTK
version. Compare the remaining lines with the reference X11 output.

```sh
python3 -IB research/personalization/scripts/review_wayland.py > "$out/wayland.txt"
tail -n +2 "$out/wayland.txt" | cmp - research/personalization/reports/luna-gtk.txt
```

See the [audio build](../../HearthAV/system/sound_design/README.md) for
regeneration, and [measurement criteria](DEFENSE_METRICS_SPEC.md) for definitions.
The [tracker](scripts/track.py) updates state with a single writer. For a new
experiment, retain prior cycles and register a new key. Never overwrite C0–C7.
