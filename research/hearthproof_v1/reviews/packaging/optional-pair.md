# Law 4 addendum for the optional package comparison

**Accept the accounting. No new review flags.** On 31 December 2026 UTC
I checked `71fc4e45e758499505bcd88535f0d87059df44be` →
`98822095612d5ed297bbb0d1c6c049d59547758b` as first published in
`6b80275790ecec192a95284520ec2166e63073cc`.

I independently recomputed the comparison from its 14 recorded bundles.
Source and instrument pins, recording and evidence hashes, acquisition
order, paired summaries, verdicts and flags agreed. The two S0 runs
measured 7/72 metrics each. The six alternating S1 pairs measured 31/72
each. All 386 measured rows met their targets and vetoes. RV-A-05 recorded
PASS on both sides.

Both source graphs contained 27 units and 22 services. All 12 services
holding capabilities had `NoNewPrivileges=yes` and `ProtectSystem=strict`.
AM-38 stayed at 1.0 and passed both checks throughout.

All 60 AM-23 cases completed without a crash or timeout. The median
of six run maxima moved from 59.76 to 57.00 ms. The median paired change
was −0.45 ms. Blocks 2 and 5 were slower. The highest candidate maximum
was 93.42 ms, below the 100 ms target and 250 ms veto.

Both scopes remained `EPISTEMICALLY_INCONCLUSIVE`. AM-66 uncertainty was
0.40 against a 0.15 limit, and all five external metrics were unmeasured.
I used recorded evidence only. This comparison cannot establish package
size, startup performance or deployment behavior.
