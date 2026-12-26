# Session 8 results · Desktop appearance and sound

**Branch candidate** · 26 December 2026 · `codex/hearth-personalization-research`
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
python3 -IB research/personalization/gui/preview.py --theme aero
```

GTK 3 and PyGObject are required. Use `--theme y2k` for the other requested style.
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

## Decisions against the original criteria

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

## Six guest cycles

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

## Design review and resources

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

## Shipping and verification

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

### Reproduce the checks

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
python3 -IB research/personalization/scripts/sample.py --check-alsa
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
xvfb-run -a python3 -IB "$review" --profile
xvfb-run -a python3 -IB "$review" --capture "$out/frames" \
  --pages themes sounds active manual attention critical
```

See the [audio build](../../HearthAV/system/sound_design/README.md) for
regeneration, and [measurement criteria](DEFENSE_METRICS_SPEC.md) for definitions.
The [tracker](scripts/track.py) updates state with a single writer. For a new
experiment, retain prior cycles and register a new key. Never overwrite C0–C5.
