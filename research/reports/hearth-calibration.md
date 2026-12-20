# Deception alert calibration journal

## Protocol registered before running controls

On 20 December 2026 the blue team reviewed the scoring source at
`79f9b2d`. The observations below describe the code before modification.
The benchmark will run only in memory against generated document event
IDs, a fake clock and an uninitialized manager with simulated counters.
It will not start the monitor, listeners, filesystem watches or a service.
No credentials, personal files or process data enter the experiment.

| ID | Claim or concern | Test and decision rule |
| --- | --- | --- |
| C1 | Tail helpers are described as exact. Several return a floor of 1e-15 and the Poisson helper sometimes subtracts a nearly unit sum. | Compare binary64 results to exact integer ratios and independent high precision decimal sums. Require zero for an impossible event and relative error at most 1e-11 for positive reference values in the stated grid. Report the worst error and count of failures. Keep policy floors separate from distribution calculations. |
| C2 | The source claims a false alarm bound and an intrusion probability. It also interprets timing as evidence of an AI tool loop. | Compare ordinary generated workloads with their matched controls at all three existing sensitivities. Count traces with any major emission, emission totals, cadence bonuses and legacy posterior outputs above 0.99. A high output on a benign fixture rules out using it as proof. These selected traces cannot estimate population false positive rates or calibrate probabilities. Check the assumptions from source separately. |
| C3 | Repeats should not add independent weight. A score is said to decay after inactivity. | Compare repeated records to a single record, an idle interval to a continuous session, and an engine restart to the same trace without a restart. Check the time windows on either side and at their endpoints. Identify which state is session local. Do not retune or lower thresholds from these results. |
| C4 | Status may conflate current settings, earlier decisions and statistical confidence. | Inspect a synthetic manager before and after a sensitivity change, before the next event, and after restart. The current threshold must follow the current setting. Keep the last decision interpretable. Preserve historical rule IDs, severity, critical guidance and existing numeric compatibility fields. |
| C5 | Source claims zero idle CPU. | Check whether reading the monitor loop establishes a zero resource guarantee. Exercise the manager's idle poll dispatch with fake backends. Count work callbacks only. No host-wide or percentage CPU estimate will be inferred from this control. |

### Discovery and reserve

Use a fixed number of selected document events, with identifiers in place
of paths. Discovery uses 500 candidate documents and 48 selected, and
validation uses 1,201 candidates and 29 selected. The fixed trace families
are a sparse interactive reference, a backup, an interactive search, a
periodic indexing batch, duplicate notifications and a session restart.
Vary document locality and interarrival times on validation. Also compare
a batch containing no monitored documents with a batch containing selected
documents. Trace inputs are conditional on events reaching the score.
A real indexer can be filtered before this stage. The denominator is the
declared family of simulations, never a count of real desktops.

Check the 20 ms cadence lower boundary at different clock origins and
the exact 30 second duplicate, 300 second alert cooldown, 900 second
fast-window and 24 hour correlation endpoints. Use distinct neighboring
values for validation. The numerical discovery grid includes zero,
ordinary and small tails, plus impossible outcomes. Reserve disjoint
rates, counts, population sizes and timestamp offsets for validation.
Commit both generators before the first discovery run. Withhold
validation outputs until changes and focused checks are frozen, then run
both the same unmodified baseline and the corrected version. Report
disagreements in event decisions separately from numerical improvements.

No operational attack testing, malicious inputs, model fitting or live
incident labels are part of this experiment. A well-calibrated probability
would require prospective, representative labeled observations, a defined
prediction window and appropriately separated evaluation data.
