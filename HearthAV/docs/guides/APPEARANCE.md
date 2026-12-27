# Personalize your desktop

Open **Appearance** under **Tools** in the security center. Each choice saves immediately
for your account. You can try a theme while editing Protection or Advanced without
saving or losing those edits. **Discard** on those pages leaves Appearance alone.

## Choose the look

Select a tile in **Themes**. With the keyboard, focus the gallery, move with the
arrow keys and press Space to apply. The gallery uses a check mark as well as
color to identify the selection. Picking a look keeps your current sound choices.

![The seven theme tiles with Luna XP selected in the desktop](../images/HearthAV-Appearance.png)

| Theme | Character | Matching artwork | Suggested sound bank |
| --- | --- | --- | --- |
| Hearth Classic | Copper and warm cream | [Cast enamel](../../system/scene-classic.jpg) | First Light |
| Frutiger Aero | Blue glass and green accents | [Morning dew](../../system/scene-aero.jpg) | Dew Drop |
| Neon | Electric pink, cyan and violet | [Liquid chrome](../../system/scene-y2k.jpg) | Pixel Flash |
| Desktop 98 | Raised square controls, navy and teal | [Home key](../../system/scene-desk98.jpg) | Dial Tone |
| Tangerine | Orange, translucent plastic and fine lines | [MiniDisc](../../system/scene-tangerine.jpg) | Jelly Keys |
| Midnight Hi-Fi | Graphite and mint light | [Receiver](../../system/scene-hifi.jpg) | Silver Disc |
| Luna XP | Windows XP blues, ivory panels and green buttons | [Rolling hills](../../system/scene-xp.jpg) | Daybreak |

**Neon** is the new name for the chrome theme. Your saved selection, pinned
artwork and sounds carry over. For a Windows XP look, select **Luna XP**,
**Match theme** and **Use as background**. Choose **Use Daybreak** for the
matching chimes. With a silent main bank, the button may say
**Turn on Daybreak**. Volume, automatic playback and individual event
choices stay as you set them. To hear the welcome chime on demand, open
**Sound effects**, choose **First launch**, then press **Play**. Opening
the app does not trigger a new startup sound.

**Artwork** can follow the theme or stay fixed when the colors change. Use the
expand button to see the full picture. **Use as background** is off by default
in all seven themes. The picture still appears in the status panel. Turn the
option on to also show it behind the panels inside HearthAV. Your saved choice
carries across themes and restarts. Select **Original shield** to hide the
picture everywhere. Your Linux wallpaper and background protection stay the same.

Fresh installs start with **Luna XP** and **Rolling hills** artwork (upgrades preserve your
saved choice, and unconfigured/invalid fallback stays **Hearth Classic**). For the previous
appearance choose Hearth Classic and Original shield. To return to each theme’s rendered artwork,
select **Match theme**. If you also want the suggested sound, press the named
button next to **Edit sounds…**. You can keep Polished Alloy with any look.
No sound plays just because you changed a setting.

## Bash inspector

The next command review opens in the theme you selected. A review already
on screen keeps its colors until you dismiss it. The inspector uses the
theme’s controls and colors and leaves pictures out of the command area.
You can change themes without turning on clipboard inspection.

[![All seven Bash inspector themes showing the same example](../images/HearthAV-Inspector-Themes.png)](../images/HearthAV-Inspector-Themes.png)

These are simulated reviews. The highlighted **[LF]** marks a line break in the
sample text. See [Bash inspector controls and limits](PROTECTION.md#bash-inspector)
for how to review an actual command.

## Pick the sounds

Open **Appearance → Sound effects**, or use **Customize notification sounds…**
on the Protection page. Changes apply to future desktop cues. An installer tune
and the Rescue session have their own playback behavior.

![Luna XP sound controls with a waveform for Scan finished](../images/HearthAV-Sounds.png)

| To do this | Change this control |
| --- | --- |
| Hear a sample | Choose an **Event** and press **Play**. **Stop**, changing a selection, or leaving the page ends the preview. |
| Give all unmodified events one sound family | Pick a **Main sound bank**. |
| Give one event a different sound | Choose an **Event**, then choose a bank under **Sound for this event**. **Use main bank** removes the override. |
| Mute one event | Pick the event and set **Sound for this event** to **Silent**. |
| Allow only urgent automatic desktop cues | Choose **Critical alerts only** under **Play automatically**. The events are Possible threat, Major intrusion and Protection interrupted. |
| Keep previews and silence automatic playback | Set **Play automatically** to **Silent**. |
| Silence all desktop sounds, including previews | Set **Main sound bank** to **Silent**. Individual overrides cannot turn it back on. |
| Lower the level | Choose 75%, 50% or 25% under **Volume**. 100% is the original file level. The system mixer is separate. |

The waveform shows the event you selected. Its peak is measured in the digital
file after volume adjustment. Your speaker volume can differ. Disable animations
in the desktop environment for a stationary waveform.

- [Hear four Daybreak sounds](../../../research/personalization/reports/daybreak.wav)
  for first launch, protection activated, scan started and scan finished.
- [Compare Scan finished](../../../research/personalization/reports/scan-finished.wav)
  in Dew Drop, Pixel Flash, Dial Tone, Jelly Keys and Silver Disc.

The hills and chimes are original HearthAV designs. Luna XP uses no Windows
wallpaper, logos or recordings.

If a sound cannot play, check the active event, main bank, automatic playback
and system volume. Playback uses `paplay`, `pw-play` or `aplay`. Visual warnings,
scan results and protection settings are independent of sound. A picture or a
chime alone cannot tell you whether monitoring is running. Read **Overview**.

## Local choices and source files

HearthAV stores short identifiers under `~/.config/hearthav/` in `theme`, `artwork`,
`backdrop`, `sound`, `sound-level`, `sound-volume` and `sound-cue-<event>` files.
If a change fails to save, the panel reloads the stored choice. Check ownership
and permissions on that folder. The app accepts built-in options only and never
loads custom code, URLs or user-supplied media from preferences.

To try the same controls in a temporary profile from a source checkout, run
`python3 -IB research/personalization/gui/preview.py --theme xp` from the repository root.
Use `--theme neon` to open the chrome theme.
Closing the preview deletes its settings. The preview starts no scans. See the
[scene sources](../../system/theme_design/README.md) and
[sound sources](../../system/sound_design/README.md) for editing and rebuilding.
The screenshots here use an isolated test profile with simulated status.
