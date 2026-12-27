# What should a security console let people change?

## Attraction and use are separate questions

In a simulated ATM experiment, visual appeal influenced ratings of usability after
use. [Tractinsky, Katz and Ikar, 2000, Interacting with Computers](https://www.sciencedirect.com/science/article/pii/S095354380000031X).
In an 80-person online shop experiment, the authors found no corresponding
effect of their aesthetic manipulation on perceived usability. Difficult interactions
reduced some aesthetic ratings after use.
[Tuch et al., 2012, Computers in Human Behavior](https://www.sciencedirect.com/science/article/pii/S0747563212000908).
These different tasks and manipulations make it risky to predict Linux users’
behavior from screenshots. Test both appeal and successful warning responses.

A simulated control-room study with 72 computer science students linked
reconfiguration to fewer errors and greater acceptance. Its participants changed
their interfaces more substantially than picking a skin.
[Burkolter et al., 2014, Applied Ergonomics](https://pubmed.ncbi.nlm.nih.gov/23684120/).
We give users direct, reversible choices and keep the location of protection
actions fixed. We have no basis for inferring anyone’s preferred style from age,
gender or installed software. Even work on preferences for historic car designs
found substantial variation in nostalgic attachment.
[Schindler and Holbrook, 2003, Psychology & Marketing](https://onlinelibrary.wiley.com/doi/abs/10.1002/mar.10074).

Presentation can also change how much users believe a message. In an experiment
on web pages, ratings of content credibility rose when the same content received
more polished treatment.
[Robins and Holmes, 2008, Information Processing & Management](https://www.sciencedirect.com/science/article/abs/pii/S0306457307000568).
There is a risk of overconfidence if this carries over to desktop security.
That is why the preview contains no green “all clear” statement. Include a
manual-only state in the task battery and ask whether files are being watched.

## What needs to stand apart

Vance and colleagues found that habituation to routine notifications could carry
over to similar-looking security warnings. Their online experiment examined
attention and adherence. [SOUPS 2019, The Fog of Warnings](https://www.usenix.org/conference/soups2019/presentation/vance).
The design implication here is to reserve clear warning treatments for actual
alerts. Avoid fake threat dialogs as a preview mechanism. Keep the real alert
text, symbol, recommended actions and severity cues intact when switching themes.
There is no claim that any skin prevents habituation.

Edworthy, Loxley and Dennis demonstrated effects of both acoustic and temporal
features on urgency judgments. [Human Factors, 1991](https://pubmed.ncbi.nlm.nih.gov/1860703/).
We therefore vary timbre independently from event timing, keep important pulses
recognizable across banks and use repeated attacks for urgent events. Increasing
peak amplitude is an unreliable way to convey severity across playback devices.
Audition is explicit and optional. Visible status remains available in silence.
A separate [peer-reviewed method for evaluating auditory warnings](https://doi.org/10.1080/00140139508925267)
informs our proposed confusion, recognition and urgency tasks. A distinct PCM
digest cannot establish that a listener can tell two cues apart.

There is evidence against relying on the abstract tones we chose. In mobile
notification tasks, sounds with familiar real-world associations outperformed
abstract earcons on recognition-related measures and preference.
[Garzonis et al., CHI 2009](https://researchportal.bath.ac.uk/en/publications/auditory-icon-and-earcon-mobile-service-notifications-intuitivene/).
We retained short synthesized sounds to support a consistent rhythmic family
across six timbres. The panel always names the event and its severity.
Test untrained recognition before teaching the mapping, then repeat after a
delay. Consider more literal sounds if users cannot reliably recognize urgency.

## Luna XP and the sound of an early desktop

In two auditory interface experiments, structured cues proved useful for
communicating information. In the first experiment, instrument-like timbres
outperformed simple tones.
[Brewster, Wright and Edwards, INTERCHI 1993](https://eprints.gla.ac.uk/3257/).
In a randomized study of 44 listeners learning medical alarm patterns, a
xylophone-like timbre received lower annoyance ratings with similar recall
to the comparison timbre.
[Anderson et al., 2023, Perioperative Care and Operating Room Management](https://doi.org/10.1016/j.pcorm.2023.100332).
The setting, training and instruments differ from our desktop use case. These
studies give us a reason to test the quality of the sound separately from
how well a listener identifies the event.

In Daybreak, a key strike and a bell share the same attack. A slow reed layer
fills out welcome and completion cues. A long reflection can mask a following
pulse, so we remove the reed and diffuse tail on the three critical cues.
We also measure the energy left when left and right are mixed into one
speaker. This helps catch phase cancellation. The remaining questions are
whether people recognize the intended era, hear the gaps, distinguish urgency
and still want the sounds enabled after repeated use. Those are separate
listener judgments.

## Engineering criteria

We borrow the W3C’s [text contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum)
and [non-text contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast)
thresholds for design checks in GTK. This is standards guidance, separate from
the studies above. All art direction, sound designs and acceptance targets are
project decisions. None of the cited papers evaluated HearthAV, these skins,
antivirus adoption, attack detection or malware prevention.
