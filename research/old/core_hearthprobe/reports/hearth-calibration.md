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

## Discovery observations before correction

The generator was frozen at `4e280df`. Loading two byte-identical copies of
`deception.py` from `79f9b2d` produced identical records for all 168 paired
event evaluations (56 rows at each of three settings). The independent
reference uses integer combinations and rational division, plus 275-digit
decimal arithmetic for the remaining formulas. No validation partition
was opened.

### C1. Formula checks

| Helper | Checks | Outside tolerance | Included failures at exact zero |
| --- | ---: | ---: | ---: |
| Hypergeometric | 40 | 15 | 11 |
| Poisson | 48 | 28 | 7 |
| Fisher combination | 6 | 2 | 1 |
| Prior and log odds | 16 | 11 | 4 |
| Total | 110 | 56 | 23 |

Some failures come from deliberate score floors in functions labeled
as exact. Others occur far above the floors. With Poisson mean 0.0125
and six observations the reference is 5.241733612647546e-15 and the old
helper returned 5.329070518200751e-15, about 1.67% high. With mean 0.0025
and four observations the relative error was 5.91e-5. A neutral evidence
value changed a supplied prior of 1e-12 to approximately 1e-9. Separate
mathematical calculations from policy bounds and retain existing alert
rules. No claim of changed detection accuracy follows from these errors.

### C2. Conditional alarms

Every sensitivity produced the same counts in this small design.
A record is one synthetic notification, and an emission is the engine's
decision to request a major alert. The notification layer is outside this
test. The last column counts the legacy numeric field greater than 0.99.

| Discovery trace | Records | Major emissions | Legacy field above 0.99 |
| --- | ---: | ---: | ---: |
| No selected document | 0 | 0 | 0 |
| Daily interactive lookup | 6 | 0 | 0 |
| Backup | 6 | 1 | 5 |
| Backup with duplicate notifications | 12 | 1 | 10 |
| Backup with one service restart | 6 | 2 | 4 |
| Interactive document search | 4 | 1 | 2 |
| Periodic indexing | 8 | 1 | 7 |
| Irregular indexing | 8 | 1 | 7 |
| Repeats of one document | 6 | 0 | 0 |

Six of nine scenarios at each setting made seven requests in total.
The field exceeded 0.99 on 35 of 56 records. The periodic indexing batch
received a positive timing bonus on five records and the irregular batch
received none. An ordinary regularly scheduled job therefore shares the
timing pattern. Each batch intentionally contains selected monitored
documents, except for the zero-event control. These are counterexamples
to attributing timing to AI or interpreting a high score as proof of
compromise. They give no population frequency or assurance about an
actual search or backup program.

Inspection also found no fitted null distribution or intrusion likelihood
for these features. The cold document calculation uses a proxy for the
number of draws and takes the smaller of two tails. The same events
inform multiple scores. A running term is clipped and each category
contributes its smallest weight to a combination formula. The result is
a maximum over dependent scores. These operations do not establish the
assumptions of the named tests or the claimed false alarm bounds. No
labeled compromise outcome enters the transformation called posterior.

### C3–C5. Timing, session state and resources

* After five idle days the next event began with the previous running
  term intact, moving it from 1.596 to 3.192. A fresh manager had zero
  signals and zero running score. Restarting during the backup yielded
  two emissions versus one in the uninterrupted control. The running
  term lacks the documented inactivity decay. Document its actual scope.
* Identical 20 ms spacings produced a 2.755849 timing bonus at clock
  origins zero and one million seconds, and zero at 1,000 seconds.
  The subtraction at 1,000 yielded 0.01999999999998181. Preserve the
  inclusive boundary within representable clock precision. The duplicate,
  cooldown and correlation window checks otherwise followed the existing
  inequalities, which must remain unchanged.
* After a balanced to cautious switch the manager advertised cautious
  with threshold 10.0, although 11.5 would apply to the next event.
  Distinguish current settings from the last observed decision and
  explicitly label scores as uncalibrated. Keep compatibility fields.
* Even an empty simulated poll invoked the notification reader, listener
  reader and pool refresh once each. The monitor has other periodic work.
  Event-driven dispatch avoids a dedicated polling thread. It cannot
  establish a zero CPU percentage. No hardware utilization was measured.

### C1 follow-up and computational cost

The initial correction passed all 110 discovery checks and retained all
168 paired event decisions. The maximum observed relative error was
6.82e-14. An independent enumeration of all subsets in populations up
to seven also passed. Under the stock Python 3.10.12 interpreter, one
larger helper input (4,096 documents, 48 selected, 512 draws and 24 hits)
was slower when each term was recomputed with independent integer
combinations. A preliminary process CPU timing of 1,000 calls per round
and six alternating rounds rose from 94.8 to 231.9 microseconds per call.
The smaller discovery inputs tested were faster. Check a recurrence
between adjacent integer counts, preserve the accuracy checks and repeat
the same timing. This diagnostic only measures the calculation.

### Precision retest and C6 wording check before editing messages

Using the adjacent integer count recurrence, 13,947 additional finite
population checks matched the independent rational reference exactly.
The repeated timing for the larger input had a median near 90.0
microseconds on the baseline and 47.9 on the recurrence. Smaller controls
(500, 48, 2, 1) and (500, 48, 12, 6) took 10.6 versus 3.3 and 28.4
versus 11.8 microseconds respectively. These are local microbenchmarks,
not an application performance guarantee. The 20 ms discovery control
now earned the same bonus at all three origins. All 168 paired decisions
in the discovery workloads were unchanged.

C6 extends the status review. With one inert synthetic document event
and fake attribution, one open generated a review saying multiple files
were accessed. A close after opening for writing on a real-document
watch was labeled a modified decoy. The accompanying major alert claimed
high confidence, although the immediate rule requires no probability
estimate. Other code paths describe an open as a confirmed credential
read and a potentially ordinary inspection as confirmed reconnaissance.
Use descriptions consistent with the observed operation. Retain historical
messages as aliases, keep the alert IDs, levels and actions, and expose
no target identifiers.

### C4–C6 retests and C7 redundant work before optimization

The new summary distinguishes a monitor with no observations, the
configured sensitivity, the threshold used at the last observation,
the last decision's score and whether it requested an emission.
Historical score fields remain available. A simulated older active
monitor also receives the explanation in the status CLI. The one-document
review now describes one monitored file. A request to disconnect, run a
full scan and use trusted offline recovery still accompanies a major
alert. The five older messages resolve to their original rules.

C7 concerns work in the routine single interactive document path. Spies
observed calls to both distribution functions followed by a constant
return value of (0.6, 0.5, False) that uses neither. A seven-round local
process CPU diagnostic with 2,000 calls per round measured medians of
15.96 microseconds at the original baseline and 6.49 microseconds after
the numerical correction. Move only the existing constant-return branch.
Require the same result for every covered case, no calls to either helper
for that branch, and both calculations in the neighboring nonconstant
case.

### Candidate freeze before validation

Freeze `c4b332f` against `79f9b2d` with the unchanged generator from
`4e280df`. All 23 focused controls pass, all 110 discovery calculations
meet the tolerance, and all 168 paired event decisions agree. The C7
retest confirmed zero unused tail calls and the same fixed score. The
next nonconstant case still evaluated both formulas. Seven local rounds
of 2,000 helper evaluations yielded median CPU times of 16.10 and 1.01
microseconds respectively for the original and revised fixed branch.
The larger process, real workload mix and idle usage were not measured.
No threshold settings, action levels or public rule IDs changed. No
validation output was read to select these edits.

## Reserved validation

The [discovery comparison](../benchmarks/hearth-calibration-discovery.json)
and [reserved comparison](../benchmarks/hearth-calibration-validation.json)
were generated on Python 3.10.12 by the
[frozen benchmark](../benchmarks/audit_calibration.py). Repeating with
different Python hash seeds gave byte-identical JSON in both partitions.

| Validation helper | Checks | Baseline outside tolerance | Revised outside tolerance |
| --- | ---: | ---: | ---: |
| Hypergeometric | 24 | 7 | 0 |
| Poisson | 30 | 20 | 0 |
| Fisher combination | 4 | 1 | 0 |
| Prior and log odds | 15 | 7 | 0 |
| Total | 73 | 35 | 0 |

The largest observed validation relative error after correction was
2.98e-14 for a positive Poisson tail. All three new clock origins agreed
on the 20 ms timing control. The original lost the bonus on each. All
other time-window controls matched between versions. The revised
sensitivity status correctly reported 8.5 for the next event and 10.0
for the earlier decision. No new thresholds were selected from these
results.

### What the ordinary workload controls establish

At each sensitivity six of the nine reserved traces requested a major
alert, producing seven emissions. A backup with a service restart
requested two. The legacy field exceeded 0.99 on 40 of 63 input rows.
The periodic indexing fixture again earned five timing bonuses.
All 189 validation pairs and 168 discovery pairs agreed on the major
decision and emission request. The 357 pairs include repeated settings,
notification duplicates and related counterfactuals. Counting them as
independent users or incidents would overstate the evidence.

**Residual concern.** The score remains uncalibrated. The preserved rules
can request strong action on ordinary document workflows when the relevant
notifications reach this layer. The tests do not estimate how often those
events reach it, how often another component deduplicates an alert or
what fraction of real users experience false alarms. Reliable operational
calibration requires prospective benign and incident observations with a
defined time horizon, independent evaluation by device and reporting of
event coverage, alerts per device-day and uncertainty for each workload.
Keep thresholds unchanged pending those measurements. Neither an idle
CPU percentage nor resistance to an AI system was established.

### Status compatibility

Historical messages resolve to their existing rule IDs. Existing
`sprt_llr`, `martingale_log`, `fisher_neg_log_p` and `posterior` fields
remain numeric for clients. They represent heuristic points, a clipped
running term, a combination score and a transformed display score.
Use `score_model`, `score_calibrated`, `score_scope` and `score_note`
for interpretation. Current `threshold` follows the configured
`sensitivity`. The `last_decision_*` fields record the previous event
and remain null until the first observation. `major_alert` describes
the last decision. An immediate action rule can fire independently
of the numerical threshold. `last_decision_emitted_major` distinguishes
a requested alert from a decision within the cooldown.

### Reproduction

Run from the checkout root with the two local revisions available.
The generator loads Python source, so use only reviewed revisions.

```sh
work=$(mktemp -d)
git show 79f9b2d:HearthAV/deception.py > "$work/baseline.py"
git show c4b332f:HearthAV/deception.py > "$work/candidate.py"
for part in discovery validation
do
  HOME="$work" PYTHONHASHSEED=0 python3 -B research/benchmarks/audit_calibration.py \
    --baseline "$work/baseline.py" --candidate "$work/candidate.py" \
    --partition "$part" > "$work/$part.json"
  cmp "$work/$part.json" "research/benchmarks/hearth-calibration-$part.json"
done
cd HearthAV
HOME="$work" python3 -B -W error::ResourceWarning -m unittest \
  test_deception_calibration test_deception.StatisticalEngineTests \
  test_deception.LiveTrapAndPackagingTests.test_packaging_signals_guidance_and_mcp_restriction
```

The 23 focused tests passed. An additional private-history regression
with desktop and relay sends, audio and subprocess launches mocked also
passed, for 24 in the combined run. Floating-point library differences on
another distribution may change the last digits in the JSON. Apply the
predeclared tolerance for formula comparisons across machines.
