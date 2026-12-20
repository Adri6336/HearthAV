# HearthAV design and motion audit

**Ar Lorg Dóchais** is the edition name in the dev6.2 preview. HearthAV remains the application name. The comparison used the supplied kit’s rendered `Alloy-Hearth.html`, its `alloy-source/player.html.in` template, the cue sheet and the embedded desktop recordings. The kit presents a sound catalog. HearthAV uses its visual language and playback feedback while keeping the scanner’s tasks, warnings and confirmation steps.

## Findings and changes

| Surface | Finding | Result |
| --- | --- | --- |
| [Overview](HearthAV-preview.png) | The edition sat apart from the wordmark. The floating shield and scan buttons competed with protection status. | The header stacks the name and edition. Separate panels show navigation, status, scan options and recent activity. Critical warnings use an explicit heading and instructions. Offline verdicts have a full row to wrap in. |
| Shared controls | Text characters approximated the band. Panel shapes, selected rows and keyboard focus differed between windows. | Shared GTK styles draw the band, cut corners, dotted section headers, brushed texture and metal controls. Selected navigation uses white labels and amber icons. Selected rows use peach and dark red. Light controls have blue focus outlines and dark buttons have ivory outlines. |
| Activity, Investigate, Protection, Advanced, Network and Quick guide | The page border consumed the content margin. Several dialogs inherited unrelated system styling. | A separate container provides consistent padding. App dialogs share the palette and titled dialogs use a dark header. File choosers and desktop notifications keep native controls. |
| [Sound preview](HearthAV-Sounds.png) | A Listen button gave feedback only after playback. A late completion could describe the wrong cue. | The readout shows the selected waveform, state, elapsed time, duration and peak. Play changes to Stop. Switching cues or banks, muting, and leaving the page cancel the preview. Old completions are ignored. Live notifications take priority over previews in the same process. |
| [Setup](HearthAV-Setup.png) | Fixed page heights and a continually scheduled pulse could waste space and work. Only the radio title was directly selectable. | Setup sizes each page to its content and available height. The full choice and description form a single accessible radio control. |
| [Offline scan](HearthAV-Offline-scan.png) and [Rescue](HearthAV-Rescue.png) | The two views used different status panels. A report containing only recognized items could open an empty category. | Both use the same shield and readout. The viewer emphasizes incomplete or flagged results. Rescue selects the first populated category and offers the same preview controls. The early boot console keeps its text layout and shows the new edition name. |
| [Bash inspector](HearthAV-Bash.png) | Rapid copies could restart a slide abruptly. Long explanations and larger text competed with the buttons. | The X11 drawer reverses from its current position. The report scrolls within the space left by the controls. Dismissal immediately clears the command rows. |
| [Firefox warning](system/firefox/blocked.html) | The extension’s static warning used unrelated browser defaults. | The warning uses the shield, stacked wordmark and a responsive ivory panel. All styling and artwork are local. The existing content policy and warning text remain in place. |

## Motion

- The reference changes selections immediately. Desktop and Rescue page switches now do the same. Buttons have a one-pixel press state. The shield stays still.
- Playback uses the GTK frame clock to reveal the played section in ivory. The time comes from the player process start and the WAV sample count. Device buffering can offset the audible sound. The animation ends at the cue duration or when playback ends.
- The drawer retains its 225 ms entrance and 150 ms exit. With GTK animations off, it opens and closes immediately. Playback still has a text state and a static waveform. Setup, scan and inspection indicators animate only while mapped and busy.

## Verification and limits

The existing two banks, First Light and Polished Alloy, contain 21 cues each. All 42 WAVs matched the kit byte for byte. For every cue the 240 displayed bar heights, duration and stereo peak matched the player data at its published precision. First Light remains the default and Silent remains available. The other four catalog banks, audition sequences and ZIP export are outside the scanner UI.

The screenshots show current source with simulated status and drive data. GTK checks covered compact and default windows, an enlarged text setting and the Adwaita dark host theme. Firefox was rendered at desktop and phone widths. A private D-Bus test exercised the native notification action. The Wayland overlay was tested with compositor anchoring mocked. Physical audio latency, a live Wayland compositor, installations, firmware changes and booting the recovery images were outside these checks. The [signed downloads](VERIFY.md) include the updated desktop and setup wizard. The separate Rescue image is outside this release. Historical VM screenshots show earlier builds.

To repeat the automated checks from this directory with GTK 3 and Xvfb available, run the following commands as an ordinary user.

```sh
python3 -B -m unittest test_alloy test_bash_drawer test_bash_inspector.Watcher test_bash_wayland test_setup_desktop test_rescue test_web_reputation
xvfb-run -a python3 -IB core/tests/desktop.py
python3 -IB core/tests/notifications.py
```
