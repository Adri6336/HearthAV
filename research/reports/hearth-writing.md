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
