# HearthAV design and motion audit

**Ar Lorg Dóchais** is the edition name in the dev6.4 preview. HearthAV remains the application name. The comparison used the supplied kit’s rendered `Alloy-Hearth.html`, its `alloy-source/player.html.in` template, the cue sheet and the embedded desktop recordings. The kit presents a sound catalog. HearthAV uses its visual language and playback feedback while keeping the scanner’s tasks, warnings and confirmation steps.

## Findings and changes

| Surface | Finding | Result |
| --- | --- | --- |
| [Overview](../../images/HearthAV-preview.png) | The edition sat apart from the wordmark. The floating shield and scan buttons competed with protection status. | The header stacks the name and edition. Separate panels show navigation, status, scan options and recent activity. The status symbol and text reflect the current report. Five buttons explain which checks are running. Intrusion, history and startup failures show [numbered recovery steps](../../images/HearthAV-Crisis.png). |
| Shared controls | Text characters approximated the band. Panel shapes, selected rows and keyboard focus differed between windows. | Shared GTK styles draw the band, cut corners, dotted section headers, brushed texture and metal controls. Selected navigation uses white labels and amber icons. Slate marks routine actions, sage marks protective choices, ochre marks cautions and crimson marks critical alerts or removal. Selected rows use a neutral tint. Light controls have blue focus outlines and dark buttons have ivory outlines. |
| [Activity](../../images/HearthAV-Activity.png) and [Investigate](../../images/HearthAV-Investigate.png) | Long explanations were cut off, and the two pages showed different time zones. | Filter unsilenced alerts, see the full reason and copy a displayed path. The redacted timeline uses local time, with UTC in tooltips and exports. Review dialogs group the file, reason and effect. Restore shows recorded warning context when available. |
| [Protection](../../images/HearthAV-Settings.png) and [Advanced](../../images/HearthAV-Coverage.png) | Pending changes on the other page were easy to miss. | Counts and a save or discard bar span both pages. App monitoring controls reflect their dependency. Technical details group coverage by subject. |
| Desktop notifications | The most urgent warnings lacked a direct route to help. | Supported desktops provide Activity and recovery actions. The guide displays fixed local advice. The only program these actions can launch is HearthAV’s Activity view. |
| [Sound preview](../../images/HearthAV-Sounds.png) | A Listen button gave feedback only after playback. A late completion could describe the wrong cue. | The readout shows the cue’s urgency family, waveform, state, elapsed time, duration and peak. Play changes to Stop. Switching cues or banks, muting, and leaving the page cancel the preview. Old completions are ignored. Live notifications take priority over previews in the same process. |
| [Setup](../../images/HearthAV-Setup.png) | Fixed page heights and a continually scheduled pulse could waste space and work. Only the radio title was directly selectable. | A dark medallion separates the shield from the background. Setup sizes each page to its content and available height. The full choice and description form a single accessible radio control. |
| [Offline scan](../../images/HearthAV-Offline-scan.png) and [Rescue](../../images/HearthAV-Rescue.png) | The two views used different status panels. A report containing only recognized items could open an empty category. | Both use the same shield and readout. The viewer emphasizes incomplete or flagged results. Rescue expands LVM options for encrypted or LVM partitions, selects the first populated category and offers the same preview controls. The early boot console keeps its text layout and shows the new edition name. |
| [Bash inspector](../../images/HearthAV-Bash.png) | Rapid copies could restart a slide abruptly. Long explanations and larger text competed with the buttons. | The full-height drawer keeps the verdict and actions visible while [long reviews](../../images/HearthAV-Bash-scroll.png) scroll. Escape always dismisses. Dangerous commands require confirmation to copy. The expandable preview identifies hidden characters. Dismissal clears the preview and steps. |
| [Firefox warning](../../images/HearthAV-Firefox.png) | The extension’s static warning used unrelated browser defaults. | The warning uses the shield, stacked wordmark and a responsive ivory panel. All styling and artwork are local. The safe exit and keyboard shortcut stand out. The [static page](../../../system/firefox/blocked.html) describes the local list match without displaying the original address. |

## Motion

- The reference changes selections immediately. Desktop and Rescue page switches now do the same. Buttons have a one-pixel press state. The shield stays still.
- Playback uses the GTK frame clock to reveal the played section in ivory. The time comes from the player process start and the WAV sample count. Device buffering can offset the audible sound. The animation ends at the cue duration or when playback ends.
- The drawer retains its 225 ms entrance and 150 ms exit. With GTK animations off, it opens and closes immediately. Playback still has a text state and a static waveform. Setup, scan and inspection indicators animate only while mapped and busy.

## Verification and limits

The existing two banks, First Light and Polished Alloy, contain 21 cues each. All 42 WAVs matched the kit byte for byte. For every cue the 240 displayed bar heights, duration and stereo peak matched the player data at its published precision. First Light remains the default and Silent remains available. The other four catalog banks, audition sequences and ZIP export are outside the scanner UI.

The screenshots use simulated status, drive and finding data. The Bash examples use local analysis of example text. No command was run from the preview. The current desktop screenshots show dev6.4 with the guided profile. The [setup image](../../images/HearthAV-Setup.png) shows the packaged installer in a fresh account. The [confirmed download controls](../../images/HearthAV-Automatic.png) can be switched off independently. Earlier VM captures remain with their original test reports.

The GTK checks cover default and short virtual displays, reduced motion, a scrollable in-app drawer, panel resizing, recovery prompts and cancellation. The private D-Bus test checks dismissal, unrelated clicks and both supported actions. Visual checks included 150% text and a local copy of the warning page in Firefox.

In disposable sessions, the X11 drawer filled a 724-pixel screen. On nested GNOME 42 Wayland it filled the 736 pixels below a 32-pixel panel. Both sessions used synthetic clipboard text to check scrolling, dismissal and exact copying. Opening the app with `gui --activity` selected the Activity table. With speech muted, Orca and AT-SPI reported focus on the table, the five status buttons, the Bash explanation and the extra confirmation checkbox. Page Down scrolled the explanation.

These checks do not measure human comprehension, accidental-copy rates, spoken output or physical audio latency. Other Wayland desktops, installations and recovery boots need separate verification.

To repeat the automated checks from this directory with GTK 3 and Xvfb available, run the following commands as an ordinary user.

```sh
python3 -B -m unittest test_alloy test_bash_drawer test_bash_inspector.Watcher test_bash_wayland test_setup_desktop test_rescue test_web_reputation
xvfb-run -a python3 -IB core/tests/desktop.py
python3 -IB core/tests/notifications.py
```
