# Personalize your desktop

Open **Appearance** under **Tools** in the security center. Each choice saves immediately
for your account. You can try a theme while editing Protection or Advanced without
saving or losing those edits. **Discard** on those pages leaves Appearance alone.

## Choose the look

Select a tile in **Themes**. With the keyboard, focus the gallery, move with the
arrow keys and press Space to apply. The gallery uses a check mark as well as
color to identify the selection. Picking a look keeps your current sound choices.

![The six theme tiles with Frutiger Aero selected in the desktop](../images/HearthAV-Appearance.png)

| Theme | Character | Matching artwork | Suggested sound bank |
| --- | --- | --- | --- |
| Hearth Classic | Copper and warm cream | [Cast enamel](../../system/scene-classic.jpg) | First Light |
| Frutiger Aero | Blue glass and green accents | [Morning dew](../../system/scene-aero.jpg) | Dew Drop |
| TikTok Y2K | Electric pink, cyan and violet | [Liquid chrome](../../system/scene-y2k.jpg) | Pixel Flash |
| Desktop 98 | Raised square controls, navy and teal | [Home key](../../system/scene-desk98.jpg) | Dial Tone |
| Tangerine | Orange, translucent plastic and fine lines | [MiniDisc](../../system/scene-tangerine.jpg) | Jelly Keys |
| Midnight Hi-Fi | Graphite and mint light | [Receiver](../../system/scene-hifi.jpg) | Silver Disc |

**Artwork** can follow the theme or stay fixed when the colors change. Use the
expand button to see the full picture. **Use as background** also places it behind
the panels inside HearthAV. It leaves the wallpaper on your Linux desktop alone.
Classic and Desktop 98 initially keep a plain or patterned background. The other
looks start with a picture. Once you set the checkbox, your choice carries across
themes. Select **Original shield** to remove the picture entirely.

**Hearth Classic** is the default look. For the previous appearance choose Hearth
Classic and Original shield. To return to each theme’s rendered artwork,
select **Match theme**. If you also want the suggested sound, press the named
button next to **Edit sounds…**. You can keep Polished Alloy with any look.
No sound plays just because you changed a setting.

## Pick the sounds

Open **Appearance → Sound effects**, or use **Customize notification sounds…**
on the Protection page. Changes apply to future desktop cues. An installer tune
and the Rescue session have their own playback behavior.

![TikTok Y2K sound controls with a waveform for Scan finished](../images/HearthAV-Sounds.png)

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
in the desktop environment for a stationary waveform. To compare the new sounds,
[listen to the same event in all five banks](../../../research/personalization/reports/scan-finished.wav)
in the order listed in the table after First Light.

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
`python3 -IB research/personalization/gui/preview.py` from the repository root.
Closing the preview deletes its settings. The preview starts no scans. See the
[scene sources](../../system/theme_design/README.md) and
[sound sources](../../system/sound_design/README.md) for editing and rebuilding.
The screenshots here use an isolated test profile with simulated status.
