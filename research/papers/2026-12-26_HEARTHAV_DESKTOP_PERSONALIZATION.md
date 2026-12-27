# Personalizing a Linux security console without obscuring its warnings

**HearthAV desktop research · Session 8 · 26–27 December 2026**

*Engineering study and design review. The independent review and participant
study remain open.* [Technical report](../personalization/FINAL_REPORT.md) ·
[Try the controls](../../HearthAV/docs/guides/APPEARANCE.md) ·
[Prototype and measurement log](../personalization/LAB_NOTEBOOK.md)

## Abstract

Can the same security console evoke an early desktop, a portable music player
or a sunlit landscape while keeping protection decisions in familiar places?
We implemented seven visual themes, independent artwork and eight sound banks
in HearthAV's GTK 3 console. We compared the original desktop with the new
implementation in an isolated Linux guest and tested actual widgets on virtual
X11 and Wayland displays. All 56 theme and sound pairings worked in the panel.
An extended review found three cases where decoration obscured text.
After revision, the lowest contrast across 770 sampled label backgrounds was
5.05 to 1. Both display protocols produced the same reported console values.
A separate [Bash inspector review](../personalization/FINAL_REPORT.md#bash-inspector-gallery)
covered six simulated verdicts in each theme. The lowest sampled contrast for
the embedded inspector was 5.52 to 1. The methods measure software behavior
and signal properties. Whether
the choices improve appeal, comprehension or long-term use remains unknown.

## Why offer a choice?

One reason to personalize is a practical tension in the design brief. The same
person who wants to recognize a familiar machine at a glance also needs to
recognize a change in its protection state. A warm first impression can be a
liability if the program looks reassuring when monitoring is off.

Two often conflated outcomes are how usable software *seems* and how well a
person can complete a task with it. In simulated ATM use, aesthetics affected
usability ratings [Tractinsky, Katz and Ikar, 2000](https://www.sciencedirect.com/science/article/pii/S095354380000031X).
The relationship differed in an online shop experiment
[Tuch et al., 2012](https://www.sciencedirect.com/science/article/pii/S0747563212000908).
In a web experiment the same content appeared more credible under more
polished presentation [Robins and Holmes, 2008](https://www.sciencedirect.com/science/article/abs/pii/S0306457307000568).
None of these studies tested endpoint security. They motivate measuring appeal
and correct responses separately, including a specific question about false
reassurance in manual mode.

The evidence for personalization also has limits. A control-room experiment
examined changes to layout and configuration in a student population
[Burkolter et al., 2014](https://pubmed.ncbi.nlm.nih.gov/23684120/).
Work on historic automobile designs found variation in nostalgic preference
[Schindler and Holbrook, 2003](https://onlinelibrary.wiley.com/doi/abs/10.1002/mar.10074).
Our design inference is modest. Let the owner choose what feels familiar.
Avoid guessing a preferred decade from a person's age or system details.

## The first review changed the visual method

The first illustrated samples read as cartoon-like to the stakeholder.
We recorded H1 as revised, retired the drafts and retained its functional
criteria. H1b used hand-built geometry, material shaders and studio lighting.
Each scene uses an object with recognizable physical details.
The Home key has a shaped cap. The portable
discs have stamped metal shutters and a transparent hub. The desktop logo
has a beveled rim and enamel inlay. Frutiger Aero uses refraction through
droplets on a ribbed blade. Neon uses a chrome knot whose reflections
carry the two accent colors. The receiver uses a milled dial and a lit meter.

Luna XP evokes an early-2000s desktop with blue title bars, a pale task pane,
cream controls and green buttons. The [new scene](../../HearthAV/system/theme_design/xp.py)
layers three ridges beneath hand-placed cloud banks. Early renders repeated
the same silhouettes. Changing the placement, turbulence and lighting made
the cloud edges less regular and recovered detail in the highlights. A blue
recovery action keeps the green accent out of the critical message. The
design keeps HearthAV's own identity, terminology and command locations.

An individual can keep the object and change the rest of the interface.
This matters because remembering a device fondly need not imply a preference
for lower contrast, noisy backgrounds, animation or sounds. After stakeholder
review we left the picture inside the status display on first use. Showing it
behind the panels is now an explicit choice in all seven themes. Users can
also restore the old shield. The app starts with Hearth Classic and leaves
the Linux desktop wallpaper alone.

![Gallery of seven themes in the live GTK panel](../../HearthAV/docs/images/HearthAV-Appearance.png)

## What must remain recognizable?

Routine notifications can affect attention to security warnings with similar
visual characteristics [Vance et al., SOUPS 2019](https://www.usenix.org/conference/soups2019/presentation/vance).
We kept status words, symbols, warning counts and actions in their existing
locations. Critical status reduces the prominence of the illustration. A red
edge and a rose panel distinguish the warning even from orange controls.
The preview plays sounds only on request and never presents a simulated
malware dialog. We did not measure habituation.

The following captures use **simulated test states**. They say nothing about
protection on the reader's machine.

| A familiar object can look reassuring when monitoring is off | A warm theme still needs an unmistakable failure state |
| --- | --- |
| [![Manual scans only in Midnight Hi-Fi](../personalization/reports/hifi-manual.png)](../personalization/reports/hifi-manual.png) | [![Critical protection check failure in Tangerine](../personalization/reports/tangerine-critical.png)](../personalization/reports/tangerine-critical.png) |

For sound, we varied the instrument while keeping each new event's attack
pattern fixed. Changing the main bank leaves individual overrides intact.
A possible threat has two short attacks and a separated final attack across
the six new banks. This choice follows evidence that both spectral and
temporal features influence perceived urgency
[Edworthy, Loxley and Dennis, 1991](https://pubmed.ncbi.nlm.nih.gov/1860703/).
A competing approach deserves testing. In mobile notifications, familiar
auditory icons performed better on several measures than abstract tones
[Garzonis et al., CHI 2009](https://researchportal.bath.ac.uk/en/publications/auditory-icon-and-earcon-mobile-service-notifications-intuitivene/).
A listener might enjoy a chime and misidentify it. We propose a confusion
matrix before instruction and again after a delay. The
[listening sample](../personalization/reports/scan-finished.wav) compares a
single routine event across instruments. It contains no critical warning.

The [Daybreak chimes](../personalization/reports/daybreak.wav) combine
electric keys, bell partials and a slow, softly detuned reed. We separated
the room sound of ordinary events from the short, dry critical signals.
A [randomized study of alarm timbres](https://doi.org/10.1016/j.pcorm.2023.100332)
found that a change of instrument could reduce annoyance with comparable
recall. These were learned medical alarm sounds. For HearthAV, sound quality,
recognition and false reassurance still require separate evaluation.

## What failed, and how we tested the revisions

The [original protocol](../personalization/DEFENSE_METRICS_SPEC.md) separated
choice counts, signal measurements, storage behavior and human outcomes.
The baseline was one stylesheet, 21 events and 42 clips. The final catalogue
has 168 distinct decoded files, including 126 new sounds. All new cues met the
duration, peak, mono power and endpoint limits. Equal timing across banks
survived a mono pulse check on the three critical events. A digest distinguishes
files. Only a listener can establish whether they are distinguishable by ear.

Several findings changed the implementation.

1. A wide table on a hidden page forced controls outside the small window.
   GTK now sizes the visible page independently. We tested the switcher and
   status actions down to 800 × 600, and larger type in two larger layouts.
2. Static swatches missed a bright region under the Classic critical signal.
   Its contrast fell as low as 3.235 to 1. Restricting the copper reflection
   to the portrait restored contrast. A wider page review also found a cream
   recovery card with near-white text in dark themes. We added checks of both
   selected and unselected backgrounds. We used the W3C's
   [contrast method](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum)
   as a design target. Coverage is limited to the sampled widgets.
3. A single archive of all effects exceeded the existing integrity limit.
   We restored the byte-identical original archive, split new banks and verified
   each shipped file. The complete Debian package has a separate 12 MiB bound.
4. A live theme change while editing protection could have confused the meaning
   of Save and Discard. Appearance now persists immediately to separate local
   files. We exercised unsaved drafts, denied writes, muted events, the player
   priority rule and keyboard-only navigation.
5. On the selected Activity row, the white text for the unsaved-change
   marker also applied to a number on a pale badge. Its contrast measured
   1.11 to 1 in Luna XP. We limited the rule to the marker, then measured
   both alert counts with their backgrounds visible. We also corrected a
   clipped pairing button and added a vertical fit check at normal text size.
6. Stopping the progress animation hid the footer percentage on other pages.
   Restoring the visible bar after the switch from indeterminate to measured
   progress kept the simulated scan percentage visible during theme changes.

## Moving the theme into command review

The Bash inspector can run separately from the settings window. It previously
kept its Classic colors even after a theme switch. It now reads the validated
theme identifier at the start of each review. We kept the colors stable for
the duration of that review and excluded the background picture. We wanted
the command text and the warning to stay in the same place while a reader
decides what to do.

We compared [all seven panels](../../HearthAV/docs/images/HearthAV-Inspector-Themes.png)
using identical sample text, then exercised each of the six verdicts on X11
and Wayland. A step number on a pale warning in the Classic theme only just
met our target at 4.501 to 1. Darkening the step numbers raised the lowest
sampled contrast to 5.524 to 1. These fixtures exercise the presentation of
a supplied verdict. They cannot establish whether the inspector assigns the
correct verdict or how a person would respond.

## The unresolved question

H4 asks whether offering a choice improves mean appeal by at least half a
point on a seven-point scale while retaining correct critical responses to
within five percentage points. The [prospective study](../personalization/STUDY_PROTOCOL.md)
specifies the order of tasks, consent, analysis, uncertainty and missing data.
No participants have been recruited. Its numeric gates cannot certify safety.
Even a relative pass with low accuracy in both conditions warrants redesign.

We recommend testing manual-mode comprehension and untrained sound recognition
first in a formative study. Both are plausible failure modes that would be
missed by counting options or asking only which screenshot looks best.
Nothing in this work estimates protection against new malware, adoption, or
attack detection. Independent review is still needed before research graduation.

[Evidence review and limitations](../personalization/LITERATURE_REVIEW.md) ·
[Reproduction and validation](../personalization/FINAL_REPORT.md) ·
[Machine-readable measurements](../personalization/state/benchmarks.json)
