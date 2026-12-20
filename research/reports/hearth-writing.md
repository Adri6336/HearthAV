# Ordinary writing and development reviews

## Preregistration before analysis

20 December 2026. Freeze the product at `87da0e3`. This independent
clean-data study concerns ordinary writing, translation and source
maintenance. Generate every fixture locally in a fresh private temporary
home. All labels are **benign** by construction. Nothing generated is
executed, installed, built or opened in an application. No other files
are scanned. Use only standard Python libraries and the local production
file policy and private history. No signature worker, notification,
monitor, user data, live program activity or network is involved.

### Questions and acceptance

* W1. Does a routine file receive a static review or declared coverage
  gap? Expect one file-policy call and one descriptor verification
  for every input per pass, an unchanged identity during inspection,
  zero review requests, matches, limits and errors. Report every
  departure, including its benign family and stable reason. Preserve
  simultaneous gap and review labels. Stub signatures cannot establish
  signature efficacy.
* W2. How many affected files, distinct projects, review callbacks and
  new Activity rows occur on initial scan, unchanged rescan and after
  a normal content edit? Require exact agreement of the two unchanged
  verdicts by file and report any new rows they generate. A repeated
  callback can refer to an existing history entry. Count new rows after
  an edit separately. Keep the history integrity check valid, and check
  that a default Activity read reflects the recorded unapproved entries
  within its display bound. Do not infer desktop popup delivery.
* W3. What is the local cost of each pass? Sum process CPU and wall
  time around the file policy including the byte-checking stub. Exclude
  writing the corpus, history operations, imports and correctness checks
  outside the policy callback. Measure peak Python allocations separately
  with a warm, untimed pass on the first project in each split. Do not
  use timing as a detection or performance pass criterion.

### Split and sampling unit

Use `random.Random` with named independent streams and seeds 20261220
for discovery and 20261221 for holdout. Four discovery projects cover
weaving, local trains, pottery and markets. Six holdout projects cover
canoeing, aquariums, birds, woodworking, language exchange and a star
atlas. Keep names and prose disjoint by project. Vary vocabulary, dates,
weekday schedules and ordinary counts deterministically. The later
revision updates each document at the same path. These projects share
templates. A file instance is a processing unit, a project is the
cluster, and repeated passes do not add independent samples.

| Family | Four files per project |
| --- | --- |
| Office notes | Plain meeting notes, Markdown agenda, CSV table, RTF minutes |
| Editorial | Markdown README, reStructuredText help, license prose, change log |
| Source | Python, JavaScript, Rust, C |
| Localization | PO catalog, JSON labels, Qt TS catalog, XML resources |
| Build metadata | Python and Rust TOML, JSON package metadata, CMake project |
| Reference | HTML guide, Markdown API examples, manual page, Python examples |

The 24 fixtures in each project produce 96 discovery files and 144
holdout files. Expect 288 and 432 timed calls respectively. Read the
initial files in deterministic order and reverse the unchanged pass.
Use the same paths for the edit. Check fixture counts, parsed formats
where supported and actual byte distinctness before scoring. Freeze
the generator and reader before the first policy run. Record discovery
before opening the reserved scoring results. Keep all results. No
production changes, model fitting or rule-specific selection are part
of this work. Report unknowns and actual denominators. No operational
false alarm rate follows from an artificial workload mix.

## Generator and measurement freeze

The generator at `938c9d4` produced 480 distinct byte strings, counting
two revisions of each file. Discovery had 51,719 bytes per revision.
Holdout had 76,187 bytes per revision. The paired-corpus CRC32 values
were `6282d12b` and `e0febcdb` respectively. The generator compares
raw bytes directly for uniqueness. It checks the generated Python
with the AST parser, parses JSON and XML including Qt TS, and verifies
the CSV record count. No generated code is run. Other formats are
plain authored examples without external validation.

A file's project stream uses
`random.Random("hearth-writing-v1/{seed}/{slug}")`, where the slug is
the lowercase title with spaces replaced by hyphens. The initial date is
a deterministic weekday in the first full week of January 2026. The edit
moves the schedule forward one day and updates the release identifier.
An independent stream with `order` in place of the slug shuffles the
initial order. The reverse pass uses the same bytes and file identities.

Use `scanner.inspect_file` with an inert descriptor reader, a fresh
`events.Log(desktop=False)` and the production rule classifier. Before
scoring, add one separate accounting control to the protocol. After all
three measured passes, issue a fabricated ordinary proofreading review
with a placeholder content ID, repeat it, then supply a second ID.
Expect new row counts of 1, 0 and 1. These are checks of the counter and
history reader alone. They never enter the corpus or review totals.

The memory sample uses the first listed project after the edit. It
checks all 24 verdicts against the timed pass. The timer includes the
adapter's byte comparison. File creation, post-call metadata checks
and Activity operations remain outside. Freeze this reader before
running either discovery or holdout through the policy.

## Discovery recorded before holdout

Run the frozen reader at `ee1718a` twice in separate processes with
Python 3.10.12, each with a fresh private home. Keep both observations.
These are technical repetitions for timing variation and repeatability.
Each trial used the same four projects and 96 paths, including 16 per
family. All 288 timed file checks per trial read the expected bytes
through the descriptor adapter once, with stable metadata. Actual
signature calls were disabled throughout.

| Trial | Timed checks | CPU ms | Wall ms | Mean CPU ms per check | Warm peak Python bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 288 | 260.502 | 261.249 | 0.905 | 13,881 |
| 2 | 288 | 234.841 | 241.198 | 0.815 | 13,551 |

Each initial, unchanged and edited pass had zero affected files or
projects, reviews, matches, errors, limits, incomplete checks, callbacks
or Activity rows. All file verdicts agreed between passes. The 24
untimed checks per trial agreed with the edited results. The separate
history control added 1, 0 and 1 rows as expected in both trials.
All non-performance fields agreed across the two trials. Keep the
same reader and two-trial design for the holdout.

## Held-out observations

The six reserved projects contained 144 paths and 288 byte-distinct
versions. Each trial checked 24 paths per family three times. Both
trials agreed on all fields except cost measurements.

| Pass in each trial | Checked | Affected projects | Reviews requested | Matches | Errors / limits / gaps | New rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial | 144 | 0 of 6 | 0 | 0 | 0 / 0 / 0 | 0 |
| Unchanged, reverse order | 144 | 0 of 6 | 0 | 0 | 0 / 0 / 0 | 0 |
| Edited | 144 | 0 of 6 | 0 | 0 | 0 / 0 / 0 | 0 |

No file had a finding. All 432 descriptor checks in each trial passed.
All initial, unchanged, edited and memory-sample verdicts agreed.
No Activity rows arose from the fixtures. The separate proofreading
control added 1, 0 and 1 rows in each trial. We checked the unapproved
Activity view with its default filters and an explicit 250-row bound.
The production history integrity check passed.

| Trial | Timed checks | CPU ms | Wall ms | Mean CPU ms per check | Warm peak Python bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 432 | 357.546 | 358.494 | 0.828 | 14,016 |
| 2 | 432 | 341.908 | 342.782 | 0.791 | 13,906 |

The following means use 72 timed visits per family in each trial.
File sizes differ by family, so the cost comparisons describe this
mix and cannot isolate parser cost.

| Family | Initial size in bytes | Trial 1 CPU ms per visit | Trial 2 CPU ms per visit |
| --- | ---: | ---: | ---: |
| Office notes | 276–3,533 | 1.292 | 1.235 |
| Editorial | 177–1,768 | 0.772 | 0.725 |
| Source | 245–1,730 | 1.019 | 0.963 |
| Localization | 158–384 | 0.553 | 0.558 |
| Build metadata | 108–178 | 0.470 | 0.447 |
| Reference | 215–1,924 | 0.861 | 0.822 |

## Interpretation and limits

All preregistered functional checks passed. There was no static
review burden on these fixtures. The study supports keeping the current
file policy for this workload. It gives no reason to adjust thresholds.

Across the two partitions there were **240 paths across ten projects**,
480 distinct versions, 720 timed visits per trial and 1,440 timed
visits in total. Another 96 checks were for memory measurement.
The holdout tests distinct topics, language selections, counts and
edits with related templates. In the preregistration, names and
prose are disjoint at the project and whole-document level. Standard
basenames and instructional sentences recur. Initial dates can fall
on any day of the first full week, including the weekend. Repeated calls and files from the same
templates are dependent. A population false-positive rate or confidence
interval would require a representative independent sample.

Each warm peak is the additional Python allocation peak observed by
`tracemalloc` during the first project's 24-file replay, including
the measurement wrapper. Process residency, native allocations and
startup fall outside that metric. Imports, corpus generation, fixture
writes and Activity storage fall outside the reported timings.
The adapter reads each small file once more than the policy alone.
The fixed `signature_calls` field declares zero actual worker calls
by design. Each completed check independently asserts one adapter call.
No conclusion follows about signature accuracy, attack detection,
live monitoring, adaptive reviews, popup delivery, larger documents,
bulk application performance or other machines.

After both scoring trials, three isolated tests passed. They validate
the corpus identifiers, reject skipped or duplicate adapter calls and
mismatched bytes, and simulate a file with two review callbacks plus
a coverage limit. The simulated file counted as one reviewed file
and one incomplete file. Its callback count stayed at three per pass
while the in-memory history added 3, 0 and 3 rows. Output excluded
the synthetic path, content and event text. This test checks the
measurement code independently of the product and corpus results.

## Reproduction

Run from a trusted checkout as an ordinary unprivileged user.
The benchmark creates and removes a private temporary home. Repeat
the two scoring commands in fresh processes for the second trial.

```sh
python3 -IBS -W error::ResourceWarning research/benchmarks/test_hearth_writing.py -v
python3 -IBS -W error::ResourceWarning research/benchmarks/hearth_writing.py --partition discovery
python3 -IBS -W error::ResourceWarning research/benchmarks/hearth_writing.py --partition holdout
```

The [aggregate rows](../benchmarks/hearth-writing.jsonl) add the
trial number to each process's single JSON result. No document
content, paths or personal data are stored in the rows. The
[generator and reader](../benchmarks/hearth_writing.py) accept
`--validate-only` to check the corpus without importing HearthAV.
