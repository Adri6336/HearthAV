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
A separate [peer-reviewed method for evaluating auditory warnings](https://pubmed.ncbi.nlm.nih.gov/7498187/)
informs our proposed confusion, recognition and urgency tasks. A distinct PCM
digest cannot establish that a listener can tell two cues apart.

## Engineering criteria

We borrow the W3C’s [text contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum)
and [non-text contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast)
thresholds for design checks in GTK. This is standards guidance, separate from
the studies above. All art direction, sound designs and acceptance targets are
project decisions. None of the cited papers evaluated HearthAV, these skins,
antivirus adoption, attack detection or malware prevention.
