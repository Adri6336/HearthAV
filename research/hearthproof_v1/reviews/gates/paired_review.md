# Law 5 review of mount permissions and Activity

**Pass for the simulated policy and GTK checks.** I compared
`6041cee670ec769768b95f9844b3054f9e5d0e89` with
`e7826f1957a9e83a8854b22ba38b0ef6ca56a606`. I read their implementation
and froze [these controls](paired_controls.json) before running them or
reading the matching developer tests. SHA-256
`bae98a7cf72785f2555d8c9059d0701d3ad528bee86e8a7b9348bd72816deab5`
covers the cases and expectations.

## Permission controls

The [C harness](paired_events.c) used four direct execution pairs and six
input pairs. Each pair has one allowed and one denied request. Replaying
three orders produced **30 allows and 30 denials** from the candidate.
The baseline matched on all 24 direct replies and 36 input classifications.
Its input loop lives inside service startup, so I tested the baseline
classifier alone. The candidate input replies also matched its classifier.

Both candidate builds accepted valid manager evidence and refused six
invalid variants at each of three synthetic mount IDs. Both revisions
recognized an unchanged home mount and rejected its replacement. In the
[receipt](paired_results.json), the direct prefix `10` records those two
checks. Input prefixes record classifier decisions. The second field gives
replies (`A` or `D`) when tested. The last field gives candidate manager
acceptance bits in manifest order.

All event records, links and mount metadata were memory fixtures. No
service ran, no marks were installed and no sample was executed. This
cannot verify real manager descriptor delivery, event coverage, capability
drop, confinement or restart. Retain the separate guest evidence.

## Desktop controls

The [Activity fixture](paired_activity.py) used real GTK 3 widgets and
styles with a 186-pixel navigation reservation. Four window sizes crossed
three themes, 1× and 2× pixel scales, 96 and 120 DPI and four states
(empty, selected, marked safe, quarantined). All 192 views per revision
preserved action labels, sensitivity and forward Tab order.

| Views | Baseline | Candidate |
| --- | ---: | ---: |
| Horizontal scrolling available | 72 | 0 |
| Action beyond initial horizontal viewport | 54 | 0 |
| Two action rows | 0 | 72 |
| Search hint wider than entry text area | 192 | 0 |

This measured allocations, text widths and focus in a private display.
It did not test other desktop pages, action execution or a live session.
A literal substring check against the five changed native, service, managed
guest and appearance test files found one shared path among twenty
(`/usr/bin/dash`) and none of the four widths. Policy and widget semantics
are shared. These synthetic repetitions give no field rate.

## Replay

Use Linux with GCC, binutils, Git, Python 3.10, PyGObject, GTK 3.24,
Adwaita, DejaVu Sans, Xvfb, xvfb-run and xauth. Run from the repository root.

```sh
python3 -IB research/hearthproof_v1/reviews/gates/paired_review.py --verify
```

The [runner](paired_review.py) exports both commits and the [matrix
driver](paired_matrix.py) verifies source hashes. Exact receipt comparison
includes GTK 3.24.33 and font geometry. Omit `--verify` to print local
measurements when the display environment differs.
