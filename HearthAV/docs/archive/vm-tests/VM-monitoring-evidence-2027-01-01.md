# Desktop monitoring and recovery experiments, 1 January 2027

This record compares `e4a075b1` with the working tree for
[ADR 0016](../../adr/0016-evidence-for-live-response-and-recovery.md) and
[ADR 0017](../../adr/0017-desktop-observation-wire-contract.md).
The [lab instructions and drivers](../../../../benchmarks/monitoring-evidence/README.md)
describe how to repeat the measurements. All runs used disposable offline
x86-64 Linux guests, read-only source inputs and private working copies.
The desktop runs used Linux 6.17.9, CPython 3.10 and an unprivileged account.
No personal applications or production daemons took part.

## Can an unrelated save inherit a burst of writes?

The hypothesis was that attributing a desktop-wide burst to each sampled
process could interrupt a game or editor. A paired trial opened six batch
files and one independent save file in separate processes. Each process
wrote to its own files. The harness required actual inotify events and
positive changes in process I/O counters. It varied sampling and save order,
held other model inputs fixed and counted nonzero response recommendations.
It never dispatched the recommendations. Each scenario ran 20 times.

| Process and scenario | Original | Candidate |
| --- | ---: | ---: |
| Independent save across all ten scenarios | 140/200 | 0/200 |
| Ordinary text writes, shared handles or incomplete descriptor sample | 0/60 | 0/60 |
| Already dense documents, plain exports, dense exports, or originals moved aside | 80/80 | 0/80 |
| Six deletions with just one dense replacement | 20/20 | 0/20 |
| Six in-place changes from repetitive to high-entropy content | 20/20 | 20/20 |
| Six deletions with six dense side files | 20/20 | 20/20 |

The single dense replacement is a deliberate sensitivity cost. Reviews
still fired for that case and for both export cases, even for ordinary
exports. In the private-writer case 120 of 120 batch names were eligible
for a subsequent recovery check. Shared handles and incomplete samples
produced zero eligible batch names. Eligibility does not confirm a repair.

An early attempt isolated the writer but still recommended action on 20
of 20 plain exports. Removing a synthetic entropy value and checking actual
samples changed that result. A single sample also missed half of the
reversed-order cases in a trial. The next revision retained observations
on two distinct outputs and separated them from the existing review
sampler. Moving originals aside can be legitimate, so only observed
deletions contribute to this replacement signal.

## Does the finding persist with real process readings?

A separate [desktop workload](../../../../benchmarks/monitoring-evidence/desktop_load.py)
used actual process mappings, descriptors, memory observations, I/O and
directory events. One child committed 8 KiB of save data to SQLite.
A second replaced a Markdown document through a temporary file. A third
reported progress through a pipe. A fourth either acknowledged the tick
or wrote 12 ZIP archives. All worked in a disposable directory. The
harness checked the database rows, document, archive count and sample
count. It disabled model adaptation and response.

Each condition ran 12 cycles with three seconds between cycles. The
first pair ran the original then the candidate, ordinary work first.
The second pair reversed both orders. Each cell combines the two runs
for the indicated version. A sample is one observation of one child.

| Condition | Original | Candidate |
| --- | ---: | ---: |
| Ordinary work, pause recommendations | 0/96 | 0/96 |
| With backups, nonzero burst features | 96/96 | 0/96 |
| With backups, pause recommendations | 48/96 | 0/96 |
| With backups, file reviews | 4 | 4 |

In both original runs all four children received six M2 recommendations
each during backups. The unchanged review count matters. A legitimate
backup can still prompt a warning. Median monitor CPU time per four-process
pass in the two ordinary runs was 4.081 and 4.751 ms originally, then
5.676 and 5.343 ms in the candidate. With backups the original medians
were 6.468 and 9.128 ms, and the candidate medians were 8.897 and
5.986 ms. Other guests were running during this test. These figures
include process observation and model evaluation only.

After adding byte-for-byte checks of every backup and database row, a
second pair in each order reproduced every count in the table. In those
runs the median CPU times were 4.860 and 4.085 ms originally, then 4.384
and 3.855 ms in the candidate for ordinary work. During backups they were
5.119 and 8.018 ms originally, then 6.033 and 5.399 ms in the candidate.
The direction of the timing difference varied across runs.

## How well do the supplied exports support a causal claim?

The local manifest checks passed. The four distributions supplied 281,268
ambient observations across 7,212 distribution and timestamp pairs, each
with 39 process identifiers. Of these observations, 47,307 had a nonzero
rename/unlink feature. Within each timestamp the feature was identical
across processes. All 36,307 file events had a zero source PID.

The static export had 1,515,403 rows and 1,065,702 distinct hashes. There
were 12,631 hashes in multiple train, validation or test partitions and
85,778 on both sides of the corpus. Even 246 hashes bearing the offensive
payload label occurred on the benign side. A distribution label cannot
establish harmful behavior. No classifier was trained on these labels.

To measure interference, the replay converted 14,427 aggregate rate rows
to 26,063 synthetic background events. Each arm injected the same 65,536
byte process write delta every three seconds. One arm also added 4,807
save events. Each arm produced 4,811 process samples.

| Arm | Original samples with burst features | Candidate | Reviews in both versions |
| --- | ---: | ---: | ---: |
| No observed save event | 3,490 | 0 | 139 |
| With save events | 3,493 | 0 | 147 |

Neither version recommended acting on this simulated process. The replay
measures feature attribution. It cannot identify an actual writer in the
source export or estimate a population false-positive rate.

## Can repeated displacement prompt review without stopping an app?

The event generator varied order, intervals, suffixes, folders and file
types. Each row counts episodes with a review, including existing rules.
The new rule has no process control authority.

| Scenario | Original | Candidate |
| --- | ---: | ---: |
| Distinct suffixes across four event-order and folder variants | 0/400 | 400/400 |
| Three suffixes with observed writes and deletions | 0/100 | 100/100 |
| Existing rapid single-extension warning | 100/100 | 100/100 |
| Intentional rename with three labels | 0/100 | 0/100 |
| Intentional rename with four labels | 0/100 | 100/100 |
| Names restored at 1.95 seconds | 0/100 | 0/100 |
| Names restored at 2.05 seconds | 0/100 | 100/100 |

Counter and date normalization reduced nuisance reviews during rotation.
This also left four counter-only displacement variants unreported in all
400 trials. A one-second settling interval warned on all 100 reversals
at 1.05 seconds. Two seconds allowed those reversals to cancel. Four
distinct intentional labels and slower restores remain nuisance cases.
The tuned scenarios are repeated controls, with no independent holdout.

Median process CPU time per event rose from 2.292 to 2.677 microseconds
over five measured batches of 32,768 events after warm-up. A repeat after
the final watch and timing adjustments measured 2.222 and 2.788 microseconds.
This isolates in-memory processing and excludes file sampling, scheduling
and UI latency.

## Can recovery preserve a later edit?

* Across six maintenance passes of 16 files, the original retained current
  copies of only 16 of 96 documents. The candidate reached 16, 32, 48,
  64, 80 and 96. The same sequence held after editing all 96 documents.
  Median process CPU per pass rose from 2.079 to 5.236 ms in this run.
  A repeat measured 2.778 and 4.831 ms respectively.
* Running a separate status or verification client between capture and
  restoration prevented both original restores. The candidate restored
  both. In the uninterrupted control both restored, but only the candidate
  preserved a later edit when undo was requested.
* Both inventories accepted 4,095 and 4,096 entries. At 4,097 the original
  published a truncated inventory and reported clean. The candidate
  reported incomplete coverage, retained the preceding signed bytes and
  returned a residual finding.
* Read-only Mint, Pop!_OS and Ubuntu live filesystem layers yielded 212,
  179 and 311 tracked entries respectively, including a synthetic user
  profile. Both versions reported one change after an edit and none after
  reversal. The selected layers matched their internal checksums. This
  did not authenticate the complete images or test a booted distribution.
* An inert child connected to a local decoy socket in a separate test.
  The candidate held that peer reversibly, left a second child responsive,
  recorded the incident and released the peer with its state intact.
  A launcher test separately confirmed that the launcher's unobserved
  child stayed responsive after the launcher was stopped or terminated.
* In the integrated case, the test peer edited one fixture and removed
  a second while its writable handle was open. Linux initially delivered
  a stale close after the delete. With `IN_EXCL_UNLINK` the monitor saw
  the delete and the other edit, stopped the verified peer, restored two
  files and preserved a third unrelated save. Undo then reversed one
  restore and preserved a new edit to the other document. The cases used
  actual Linux process samples, directory watches and a private socket,
  with mock activity logging. Other tests covered identical saves,
  corrupted earlier copies and a later edit with indistinguishable file
  metadata.

## Does a desktop packet displace process evidence?

Three desktop frames went through the live-feature Rust parser in a
temporary build. In fresh engines, 16 repeats per frame produced no cues,
learning freeze or response at level 3 or higher in Adaptive and Strict
modes on both power profiles. A second test gave a trusted reader a
numeric inode value equal to the desktop token. The reader inherited
Static evidence only in the trusted control. A process-targeted positive
control still produced a cue.

In an initial mixed control a process score of 1.5 fell below the active
plane threshold even without desktop traffic. A score of 2.0 produced
the intended active observation at response level zero. With 16 process
observations interleaved with 512 distinct desktop tokens, the initial
single-table implementation lost the first process's earlier Kernel
signal. After separating the keys and giving process evidence priority,
the next active planes, scores and response levels matched the
process-only reference. The larger control filled all 176 cold slots
with process evidence and interleaved 5,632 tokens. It also matched.
Both controls ran for each packet type on AC and battery profiles.
These counts are per control. The storage limit stayed at 176 combined
cold entries.

## Do the services work after packaging?

The [watchdog fixture](../../../tests/vm/check-watchdog.py) initially
staged zero Python modules. It looked in the old source directory.
After loading the desktop manifest and updating two simulated interfaces,
the guest staged 144 Python files. With systemd 249, the native launcher
started the monitor before an admission lease existed. Learning remained
paused. A second, unprivileged reader checked the service state. The
fixture recognized a running check, a simulated kernel coverage gap, a
failed verifier, recovery, timer shutdown and monitor shutdown. This uses
a stand-in scanner, kernel report and initial guard checkpoint.

In separate guests the [managed package test](../../../tests/vm/check-managed.py)
ran the actual guard, scanner, relay, independent verifier and private
Downloads mount. It used 2 virtual CPUs, 6 GiB of RAM, Linux 6.17.9,
Landlock ABI 7 and ClamAV 1.5.5 with a local database of 3,628,203
signatures (daily 28227). Network updates could not run in the offline
guest. The package and its data were confined to the guest. A headless
notification substitute recorded no user interaction.

The [worker assertion](../../../tests/vm/quarantine.py) initially rejected
the primary scanner's second channel. It now checks the reported channel
and its descriptor, still requiring the independent scanner to use the
ordinary full database. The full-scan run used five inert, distinct EICAR
test files, including ZIP and nested ZIP fixtures. A sixth file with
shared write permissions stayed in place. The test verified the activity
checkpoint, restoration, unloading on opt-out, continued warnings and
review without quarantine for an archive with synthetic labels.

End-to-end relay readiness took 14.42 s, including guard and worker
checks and watch registration. Once ready, median time from detection
to quarantine fell between 240 and 250 ms, bounded
by consecutive database observations. The largest upper bound from
file close to observation of quarantine was 363 ms. In the separate
[response benchmark](../../../../benchmarks/response_timing.py) with
a simulated guard, five warm responses had a median of 339 ms. One
on-demand response took 15.89 s. Startup costs and these short runs
do not predict performance on a particular desktop.

In a third guest the [installed desktop workload](../../../tests/vm/monitored_desktop.py)
turned on behavioral response through the CLI after the guard reported
ready. The same monitor remained active throughout. All four workers
exited normally. All 12 database payloads, the last editor revision and
all 144 ZIP contents matched. The two document review windows each
produced one warning. There was no recorded containment or repair.
Baseline and history checks passed during the run and after the work.
Turning off active healing left app monitoring on. The guest reported 63
model ticks and 63 mapping checks in the interval. These totals include
other processes. Median dispatch-to-completion time across 12 worker
cycles was 5.20 ms with a maximum of 6.25 ms. No frame rate was measured.

One run of the full suite observed stale decoy records. Repeating the
index read with identical apparent file timestamps and taking an
existing monitor lock without a file change each reproduced the stale
result. After removing the cross-traversal cache, both checks passed
100 consecutive times. A traversal still uses its original view.

Another test tried to simulate replacement of the daily signature archive
using two writes to one inode. On the guest's RAM filesystem 111 of 300
runs failed because the two metadata samples could match. The corrected
test first checks stale and current archives. It then replaces the open
archive with a distinct inode during the check. All 300 repetitions
passed. The signature verification code did not change for this case.

## What remains unproven

The IPC tests excluded installation, daemon service authentication and
attached kernel probes. The cache tests checked slot counts and outputs.
Actual allocator overhead and desktop scheduling can vary by system.

The experiments use inert workloads and local copies. They establish
specific regression properties. They do not measure resistance to an
adaptive adversary, recovery after full account compromise, gaming frame
times or everyday interruption rates. Independent backups and validation
on representative desktops remain essential.
