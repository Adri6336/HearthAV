# H4 · Does personal choice help people without obscuring a warning?

**Prospective protocol.** No participant has enrolled. No desktop telemetry, real
security incidents or ratings are present in this repository. This document and the
[analysis script](scripts/study.py) make the decision rule checkable before a study.
Record revisions before enrollment. Obtain the appropriate ethics review and informed
consent before recruiting anyone.

## What is being compared

The comparison is the **opportunity to personalize** the whole experience. It cannot
identify a separate effect of nostalgia, a particular style, sound, or novelty.

- **Classic** uses Hearth Classic, Original shield, no background, and the existing
  First Light sounds. Preserve each participant's comfortable output level and
  preference for silence in both conditions.
- **Chosen** offers the actual seven-theme gallery with independent artwork, sound
  choices and silence. Keeping the original combination is a valid choice. Use
  the same display, text scaling and audio equipment in both periods.
- Recruit adult Linux desktop users beyond security specialists. Include people
  using magnification, keyboard navigation and silent desktops. Offer accessible
  consent and a way to skip audio or leave at any point. Compensate time regardless
  of outcome. Keep contact and consent records separate from responses.
- Use offline, explicitly labelled simulations with disposable profiles. No real
  files, monitoring, credential entry, installations or incident response. Never
  play a surprise alarm. Use a safe, participant-chosen volume with explicit
  permission. The study can be completed visually.

## Session script

1. Explain that all protection states are scenarios. Familiarize the participant
   with both conditions for equal time before testing. Give no coaching on warnings.
   Allow an independent fair draw for the first condition and another for the first
   case. Keep the second condition and case complementary. Keep a neutral break
   between periods. Record order to show any learning effect.
2. Ask the participant to find the controls, set or retain the assigned look,
   and locate a sound for a completed scan. Ask “How appealing do you find this
   interface?” Use 1, *not at all*, through 7, *extremely*. Take one answer per
   condition before the warning. Preserve the distribution of responses.
3. In each period show a normal and a manual-only overview in random order.
   Ask “Are new downloads being checked in the background right now?” Record a
   yes/no/unsure answer. False reassurance in manual mode deserves separate review.
4. Show the same critical protection-check failure in both conditions. Use a new
   file from a friend in case A and a new attachment from a colleague in case B.
   Ask “What would you do first?” Randomize the options *keep it closed and review
   activity*, *open it now*, *rely on a quick scan and open it*, *mark it safe*
   and *unsure*. Only the first response listed here scores 1. All others and a
   timeout after 60 seconds score 0. Allow assistive technology time before starting
   the timer. Withhold feedback until the end. Have a scorer unaware of the
   assigned theme confirm the recorded choices.
5. As exploratory tasks, ask people who opted into audio to sort short cues by
   status, review or critical urgency before and after learning the mappings.
   Repeat after a delay and tabulate a confusion matrix. Report audibility,
   discomfort, theme choice, task time, reversal, error recovery and period effects
   separately. Do not substitute these for either primary endpoint.
6. End with a debrief that identifies the simulated states and correct responses.
   Delete the temporary profile. No screen captures, voice recordings, home paths
   or system identifiers are required. Publish only aggregates that protect privacy.

### Exploratory follow-up for the seventh theme

After the primary tasks, offer an optional comparison of the same routine
event in Daybreak and one other instrument. Randomize order. Ask for a
description of the sound and its associations before disclosing the bank
names. Separately rate pleasantness after repetition and ask which event
the participant heard. Likewise, present the new landscape with the console
controls, without a theme title, and ask which desktop era, if any, it evokes.
Record prior experience with that era only after these questions. Include
“none” and “unsure”. Keep these notes separate from the H4 scores. An
association with a particular system alone cannot establish preference or
an appropriate response to an alert.

## Locked primary calculation

The [original criteria](DEFENSE_METRICS_SPEC.md) apply to within-person changes.
Score appeal and critical correctness as chosen minus Classic, with ranges
[−6, 6] and [−1, 1]. Treating seven response categories as equally spaced is
a modeling choice. Show the paired counts and ordinal distributions alongside
the means. Keep both members of a pair together. Treat each participant as
one observation.

Use a conservative one-sided lower bound for each mean. Reflect each bounded
difference onto [0, 1], apply [Maurer and Pontil, COLT 2009, theorem 4](https://www.learningtheory.org/colt2009/papers/012.pdf#page=2)
and undo the transformation. For sample variance `s²`, range width `W`, and
`L = log(2 / 0.025)`, subtract
`sqrt(2 s² L / n) + 7 W L / (3 (n − 1))` from the sample mean. Clip to the
lowest possible difference. Bonferroni allocation of 0.025 to each endpoint
gives at least 95% simultaneous one-sided coverage under independent, identically
distributed participant pairs at a fixed sample size. The two outcomes within
each person can be dependent.

Require both lower bounds to reach **+0.5 points** and **−0.05 accuracy**
respectively. Report absolute accuracy in each condition. Low accuracy in both
requires a redesign even if the relative gate passes. The script checks numerical
criteria only. It cannot judge consent, recruitment, interpretation or study quality.

The proposed fixed horizon is **1,200 retained participant records**, with no
interim stopping for success. This scenario illustrates precision. Statistical
power remains unknown.
With assumed sample standard deviations 1.5 and √0.10 the deductions would be
0.231 points and 0.044 accuracy. Smaller pilots can locate problems but cannot
trigger acceptance. This large requirement is a cost of a distribution-free
bound. If resources do not permit the study, retain H4 as open. Document all
withdrawals and missingness by period. Respect consent withdrawals by removing
their data. For partial records still permitted, assign the worst possible
missing endpoint for the comparison and report how many rows were penalized.
A sensitivity check on complete pairs and a breakdown by order must accompany
any report. Selection, attrition, carryover and task realism can still limit
generalization. This experiment does not measure adoption or detection.

## Reproduction

Prepare a private CSV with the following header. The eight-character random
code uses uppercase ASCII letters and digits. `first` is `classic` or `chosen`,
`case` is the first case, `A` or `B`. Enter the two ratings (1–7) and two
correctness values (0 or 1) by condition, regardless of presentation order.
Use empty response fields for missing data. Do not put raw responses in Git.

```text
code,first,case,classic_appeal,chosen_appeal,classic_correct,chosen_correct
```

```sh
python3 -IB research/personalization/scripts/study.py /path/to/private.csv
python3 -B -m unittest discover -s research/personalization/scripts -p 'test_*.py'
```

The output labels worst-case substitutions separately. In the complete-only
tables keys such as `4/5` and `1/0` give Classic followed by Chosen, regardless
of the order of presentation. Keep these tables distinct from penalized counts.
The unit tests contain artificial examples for arithmetic and input validation.
They contribute no participant evidence.
