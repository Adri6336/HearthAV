# How often does an ordinary synthetic task request a major trap alert?

## Journal and preregistration

20 December 2026. Freeze the runtime at `e060d69`. This entry precedes
the benchmark and its results. No runtime changes, tuning, monitoring,
file accesses by simulated users or external programs are part of this test.

**Prior finding.** The [blue-team study](hearth-calibration.md) saw major
requests on six of nine selected traces at each sensitivity. Three of those
six were versions of one backup. The traces usually began after monitored
documents had already been selected. They establish a possible alarm on
ordinary activity. Using 6/9 as a frequency for ordinary users or scans
would count related scenarios as independent and overlook unexposed tasks.

**Question S1.** How much does counting tasks before sampling monitored
documents change the denominator? Report every task, exposed tasks with
one or more score inputs, tasks with any major request and total requests.
Count repeated requests separately. Include zero-exposure sessions in
the first denominator, even though they never reach the engine.

**Question S2.** How often do existing settings disagree on the *same*
task? Compare sessions with any request at sensitive, balanced and cautious.
Count disagreement directly on each paired task. Attribute the first
request to the decision's reported reason, which has precedence rules
when several conditions hold. Do not infer that removing a component
would change the decision. Keep current thresholds and rule IDs.

**Question S3.** Does a different mix of ordinary work reproduce the
concern outside the original fixtures? A major request on a held-out
interactive and a held-out background task establishes that the concern
extends to both modeled contexts. Any result warrants reporting, including
zeroes. A passing functional control checks the configured rule only.
There are no incident labels, so no detection rate, real-world precision
or operational false alarm frequency can be estimated.

### Sampling plan

Use only `deception.EvidenceEngine.record` on invented identifiers. Exclude
the trap manager, the Rust fusion engine, the adaptive model, the activity
log, notifications and all real operating system inputs. Model eligible
older documents only. Start each task with an empty engine. Choose 48
monitored positions uniformly without replacement within each synthetic
library, independently of task size, timing and folder layout. Each task
visits a prefix of a synthetic ordering without repeats. Only the selected
positions in that prefix become observations. This models one read per
document with perfect delivery in a fixed pool. Keep the engine's pool
arguments at the opening snapshot using the manager's population floor.
No rearming, filtering, attribution, missing telemetry or service restarts
are simulated. Background and interactive are assigned task contexts.

Use different synthetic libraries and task parameters in discovery and
holdout. Each cell has 64 independently seeded libraries in discovery
(sizes 256, 1,024 and 3,072) and 160 in holdout (384, 1,600 and 3,840).
These fit the current limit of 4,096. A library hosts one task. Uniform
inclusive integer choices vary document counts within each range. Select
one interval uniformly from the range in seconds for each library, with
independent jitter from 0.8 to 1.2 times that interval on each gap.
Group consecutive documents in folders of the given width. A single
folder means all documents. These are design choices to span routine
local and scheduled work, without assuming an observed usage distribution.

| Task | Context | Discovery documents | Holdout documents | Seconds per gap | Folder width |
| --- | --- | ---: | ---: | ---: | ---: |
| Reference lookup | Interactive | 1 | 1 | No gap | Single |
| Album browsing | Interactive | 8–15 | 16–25 | 5–20 | Single |
| Project comparison | Interactive | 4–8 | 9–13 | 30–120 | 2 |
| Workday lookups | Interactive | 6–10 | 11–14 | 900–1,800 | 1 |
| Sync inventory | Background | 5–12 | 13–20 | 1–5 | 4 |
| Scheduled catalog | Background | One sixteenth | One eighth | 0.3–1 | 16 |
| Archive verification | Background | All | All | 0.1–0.3 | 32 |
| Periodic organizer | Background | 3–6 | 7–10 | 1,200–2,400 | 1 |

The single lookup and complete archive are endpoints to anchor the
comparison. The design represents eight task types, offering **24 cells**
per split, with fixed equal weight. Each draw represents a synthetic
library under one template, never an independent real user. The primary
unit is the entire task. Keep partitions, settings, requests and repeated
records separate. Templates shared across splits limit generalization.
Use independent random streams labeled by split, task, library size,
replicate and purpose. Commit the generator before discovery. Freeze
it before opening holdout and report any deviations.

### Checks and reporting

* Verify expected exposure independently with the exact probability of
  at least one selected position from combinations. For the observed
  task sizes, compare each cell's sum of these probabilities with observed
  exposure. Require agreement within five conditional standard deviations,
  exact for deterministic cases. Keep every cell and report any failure.
* Use the existing public scoring controls in
  [test_deception.py](../../HearthAV/test_deception.py) separately at all
  three settings. Check both immediate-rule examples and the two-category
  positive control, plus a single interactive record and an empty engine.
  No control contributes to the task counts.
* Check major and emission consistency, configured thresholds and reported
  reason codes. Compare the same partition under two Python hash seeds.
  Report the proportion of tasks with any request and the conditional
  proportion among exposed tasks. For all-task estimates, report a
  conservative two-sided 95% bound on Monte Carlo error under independent
  draws using `sqrt(log(40)/(2*n))`. It applies to a single stated
  simulation average. It does not account for task choice, input delivery
  or device diversity. Avoid treating a fixed synthetic design as a
  population sample or propagating its uncertainty to real systems.

## Discovery and freeze before holdout

Protocol `d7566d5`, generator `afa9cdf` and runtime `e060d69`. On CPython
3.10.12 the [discovery output](../benchmarks/hearth-specificity-discovery.jsonl)
was byte-identical for hash seeds 0 and 137. The functional checks passed
at all three settings. The initial major request on every affected task
had the time-weighted score reason (`wald_sprt`). All three settings agreed
on the binary outcome of all 1,536 tasks. Each gave the following totals.

| Task context | All tasks | Exposed | With a major request | Total requests |
| --- | ---: | ---: | ---: | ---: |
| Interactive | 768 | 260 | 49 | 49 |
| Background | 768 | 522 | 407 | 502 |
| Total | 1,536 | 782 | 456 | 551 |

Counting tasks before selection gave 29.69% with a request, versus 58.31%
among exposed tasks. The Monte Carlo bound for the all-task fraction is
±3.47 percentage points. The 10,452 delivered records include 9,216 for
the full archive task alone. Treating records as independent trials would
give that workflow disproportionate weight.

All 24 exposure checks passed. The largest difference, for the organizer
in the largest library, was 11 exposed tasks against 4.39 expected
(3.28 conditional standard deviations). An independent calculation using
the probability of drawing every visited document from the unmonitored
set agreed with the expected counts to output rounding. Keep all draws.
No changes to code, parameters or endpoints before opening holdout.

## Held-out findings

**Under the chosen workload mix, 1,265 of 3,840 tasks (32.94%) requested
a major alert.** The three settings agreed on every task's binary outcome.
The [holdout](../benchmarks/hearth-specificity-holdout.jsonl) used the
frozen code from `399227f`. Each row below contains 160 independent draws
at each of three library sizes, totaling 480 tasks per type. Results are
per sensitivity, with no pooling across settings. No threshold was fitted.

| Task | Exposed | With a major request | Total requests |
| --- | ---: | ---: | ---: |
| Reference lookup | 23 | 0 | 0 |
| Album browsing | 250 | 80 | 80 |
| Project comparison | 184 | 57 | 63 |
| Workday lookups | 197 | 1 | 1 |
| Sync inventory | 242 | 123 | 123 |
| Scheduled catalog | 480 | 474 | 481 |
| Archive verification | 480 | 480 | 865 |
| Periodic organizer | 157 | 50 | 70 |
| **Total** | **2,013** | **1,265** | **1,683** |

**S1. Exposure and repeated requests.** Of the 3,840 tasks, 1,827
delivered zero records. Among the 2,013 with at least one, 62.84%
requested a major alert. The simulation's all-task error bound is about
±2.19 percentage points for one fixed setting. There were 27,763 input records
and 418 requests beyond the first per affected task. A separate balanced
replay counted `emit_major` directly and matched the engine counters
in all 48 cells across the two splits. On holdout, 263 tasks produced
more than one request. Subsequent history deduplication and notification
handling sit outside this experiment.

**S2. Sensitivity.** Sensitive (8.5), balanced (10.0) and cautious
(11.5) gave identical affected-task counts and request totals in all
24 held-out cells. The first major reason was `wald_sprt` for every
affected task. This code identifies the time-weighted score. Its
name alone cannot establish statistical validity. Equal observed task outcomes do not imply
that all inputs, decision timestamps or other rules behave identically.
There is no support here for promising that a settings switch will
resolve these alerts.

**S3. Coverage across contexts.** Interactive tasks requested a major
alert in 138/1,920 cases (7.19%) and background tasks in 1,127/1,920
(58.70%). Both contexts meet the prespecified criterion. Scheduled
cataloging and archive verification together accounted for 954/1,265
affected tasks, despite comprising one quarter of the design. The mix
therefore matters. The smaller library contributed 596 affected tasks,
the medium 347 and the larger 322, each out of 1,280. Comparing these
results with discovery as a trend would conflate changes in task size,
library size and random draws.

All functional checks passed. The 24 observed exposure counts met the
prespecified check. The largest discrepancy was 2.09 conditional standard
deviations for album browsing in the medium library. Computing the
probability of no selection both as `C(N-d,48)/C(N,48)` and as
`C(N-48,d)/C(N,d)` agreed to output rounding for library size N and
task size d. Both hash seeds reproduced identical holdout output. The
counts describe variability within the specified generator only.

## Interpretation and recommendations

The earlier 6/9 result identified a real decision-path concern in
simulation. This independent set also shows major requests for ordinary
tasks when input records reach the scorer. Every modeled task involves
older eligible documents. Uniform selection, perfect delivery, a frozen
pool and a fresh engine on each task simplify the problem. In particular,
an entire archive visit reaches every modeled selected document. Real
sessions have different library composition, work mixes, prior activity,
filtering, attribution and delivery. The direction of the combined
difference is unknown. There is no estimate of user disruption per day,
incident prevalence, detection sensitivity, or specificity on Linux hosts.

1. Preserve urgent response guidance. Describe a trap threshold crossing
   as an observation. A major request alone establishes neither a
   signature hit nor an identified reader. Keep independent alerts visible
   even when the requested file scan reports zero signatures.
2. Track the stages separately in future consented validation. Count
   eligible tasks, observed tasks, engine requests, unique stored alerts
   and delivered notifications. Report the first alert and repeat burden
   per device-day, stratified by task and platform. Keep unknown attribution
   explicit and avoid recording file names or contents in study summaries.
3. Keep these settings frozen pending independently labeled data. Define
   a tolerable disruption budget and minimum functional coverage in advance.
   Separate development and prospective evaluation by device and time.
   Include independent positive controls and incident adjudication. Treat
   the now-published synthetic cells as regression fixtures in later work.

## Reproduction

From this checkout with CPython 3.10.12, use an empty scratch home and
the [benchmark](../benchmarks/hearth_specificity.py). No external package
or network is required. The first JSON line gives totals, settings and
first-request reasons. Each subsequent line is one task and library cell.
Arrays use the first line's settings order.

```sh
set -eu
work=$(mktemp -d)
for part in discovery holdout
do
  for seed in 0 137
  do
    HOME="$work" PYTHONHASHSEED="$seed" python3 -B -W error::ResourceWarning \
      research/benchmarks/hearth_specificity.py "$part" > "$work/$part-$seed.jsonl"
    cmp "$work/$part-$seed.jsonl" "research/benchmarks/hearth-specificity-$part.jsonl"
  done
done
```

The source digest for `HearthAV/deception.py` in this run was
`ce719036d8e054b539322002c16d9bd7618a0d9d4252674f95bcf18b48650794`
(SHA-256). The benchmark imports that file from the local checkout.
The frozen runtime and benchmark are available together at `45c5b83`.

### Integration cross-check

After publication, replaying the documented procedure against `45c5b83`
reproduced all four output files byte for byte. The integration branch's
updated alert wording at `01f0b6e` changed the source digest. A separate
replay using that scoring file and the same benchmark with hash seed 0
matched both frozen partitions byte for byte. This checks decision output.
It does not test the desktop presentation or the notification path.
