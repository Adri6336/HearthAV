# Measurement notes · 30 December 2026 UTC

## What was measured

H8 preserves observations and strict dependencies in the registered finite
domain. H9 computes a may-set, follows a given sequence of branch choices, and
reads separately supplied visible completion records. These three H9 calls
have different information. An independent comparison checks the execution
witness and the visibility projection.

The [protocol](PROTOCOL.md) was committed before implementation at `fadde848`.
The H8 and H9 functions landed at `03ac1cda` and `51d88c75`. The independent
challenge lock `ab73af38` preceded the [final harness lock](FREEZE.md)
`57e61fd8`. The candidate author received only the public request bytes.
All six runs agreed before the [reply commitment](evidence/commitment.json)
at `6805247c`. The reviewer graded those outputs at `179d742d`. Timing
analysis followed separately at `d3c9e260`.

## Independent public comparison

The [reviewer results](review/results/public.json) cover each public query
once. Replication does not multiply the denominator. Unsupported describes
the H9 wrapper domain. Those same rows also have a null (unknown) result.
Unknown and invalid are statuses, separate from correctness.

| Suite | Expected | Attempted | Completed | Correct | Failed | Unsupported | Unknown | Invalid |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| H8 typed graphs | 1,024 | 1,024 | 1,024 | 1,024 | 0 | 0 | 0 | 0 |
| H8 missing generation | 256 | 256 | 256 | 256 | 0 | 0 | 256 | 0 |
| H8 missing coverage | 256 | 256 | 256 | 256 | 0 | 0 | 256 | 0 |
| H8 strict cycle | 256 | 256 | 256 | 256 | 0 | 0 | 0 | 256 |
| H8 observation conflict | 256 | 256 | 256 | 256 | 0 | 0 | 0 | 256 |
| H8 timing probes | 64 | 64 | 64 | 64 | 0 | 0 | 0 | 0 |
| H9 possible effects | 885 | 885 | 885 | 885 | 0 | 0 | 0 | 0 |
| H9 ordered derivations | 2,163 | 2,163 | 2,163 | 2,163 | 0 | 0 | 0 | 0 |
| H9 full and masked observations | 4,326 | 4,326 | 4,326 | 4,326 | 0 | 0 | 0 | 0 |
| H9 unsupported constructor | 885 | 885 | 885 | 885 | 0 | 885 | 885 | 0 |
| **Total** | **10,371** | **10,371** | **10,371** | **10,371** | **0** | **885** | **1,397** | **512** |

Each H8 plane contributes 128 graphs and 128 single-defect twins. The
independent comparison checks exact typed nodes, edge kinds, strict paths,
origin sets, parent attribution, coverage and time bins. All 1,024 complete
graphs were recoverable. A missing generation or coverage interval yields an
unknown whole-stream answer. Malformed combinations of several simultaneous
defects are outside this denominator.

For the minimal H9 pair `branch(skip,write)`, the capability is always
`["write"]`. The left path executes nothing. The right path executes a write
and shows it only with full visibility. With all writes hidden, both visible
lists are empty. A hidden write cannot be inferred from the shared summary.
The 2,163 ordered derivations and both projections of each were checked even
where several choices yield identical effects.

## Existing static analysis

The [static comparison](review/results/static.json) checks each supported
program against its independent may-set. [The lowering](static_views.py) emits
only fixed tokens and unique unconstrained branch conditions. The 885 trees
give 858 different source strings because statement concatenation erases
sequence grouping. For instance both associations of three consecutive
leaves produce the same statement list. Program and source digests are kept
separately. The fixture syntax is parsed and never run.

| View | Attempted / completed | Exact may-sets | Failed | Unsupported |
| --- | ---: | ---: | ---: | ---: |
| [HearthShell AST](../../../HearthAV/src/hearthshell/hearthshell_python_ast.py) opened-read and opened-write lists | 885 / 885 | 885 | 0 | 0 |
| [ACG](../../../HearthAV/src/scanning/hearthprobe_acg_rules.py) two syntax predicates | 885 / 885 | 885 | 0 | 0 |
| [Public ACG](../../../HearthAV/src/scanning/hearthprobe_acg.py) specialized capability and signal classes | 885 / 885 | unavailable | unavailable | 885 |

HearthShell visits both arms of an `if`. Its projection returned 19 empty
sets, 183 read-only, 183 write-only and 500 containing both. The two ACG
predicates are a narrow syntactic comparator. The public classifier returned
empty capabilities and signals on all 885 records. It has no generic may-set
field, so those rows provide no measurement of generic effect accuracy.
There is no inference about arbitrary source, native binaries or completed
activity.

## Efficiency

Each process ran 100 stress batches and 100 simple twins at each of 96,
128 and 256 KiB per adapter, following 10 warmups per group. Across six
processes this gives 7,200 timed batches and 720 excluded warmups. All
completed, with **zero** crashes, timeouts or batches at or above 250 ms.
The slowest public adapter call took 1,395,433 ns. Static comparison
timings are separate. The raw records use integer nanoseconds and Linux
peak RSS in KiB.

| Run | Stress max (ms) | Simple max (ms) | Peak RSS (KiB) | Worker wall (s) |
| --- | ---: | ---: | ---: | ---: |
| Host 1 | 84.133 | 51.425 | 41,716 | 25.912 |
| Host 2 | 47.447 | 47.067 | 41,052 | 22.738 |
| Guest Direct 1 | 37.426 | 47.377 | 42,520 | 20.303 |
| Guest Direct 2 | 49.423 | 50.494 | 42,524 | 22.716 |
| Guest Phase-2 1 | 37.605 | 36.382 | 42,744 | 20.043 |
| Guest Phase-2 2 | 42.288 | 46.101 | 42,744 | 19.826 |

The [72 group rows](evidence/latency.csv) give nearest-rank p50, p95, p99,
maximum and peak RSS by run, size, adapter and shape. [Public timings](evidence/public.csv)
cover validation, dispatch and canonical reply encoding. Static timings
cover lowering and analysis on supported programs. [Batch generation](stress.py)
uses indices 0–9 for warmups and 10–109 for measured samples. H8 stresses
40–48 parents, a 12-step attribution chain and 16 redeliveries. H9 stresses
nested choices and repeated observations. Simple twins match byte size.
The number of requests can vary by shape. At most 307 bytes are padding.
Each timing covers JSON decoding, the adapter calls and encoding of results.
RSS is the worker's cumulative high-water mark. CPU scheduling and batch
composition preclude causal speed comparisons between modes.

The host used x86-64 Linux 7.2.15-76070215-generic, Python 3.10.12 and an
affinity mask of 12 CPUs. [Boot 1](evidence/boot-1.json) and [boot 2](evidence/boot-2.json)
used the same image ID, Linux 6.8.0-163-generic, Python 3.12.3, two vCPUs,
2,048 MiB RAM and unprivileged UID 1000. The process address-space cap was
512 MiB. Deadlines were 180 s per worker and 420 s per boot. Both Phase-2
records show Landlock ABI 4, seccomp, no-new-privileges, MDWE and stdout
redirection active. The [recorded sources](evidence/manifest.json) cover only
the measured baseline paths, lab dependencies, harness and adapters.

## Additional regressions and limits

The [first supplementary review](review/results/probes-v1-failure.json)
reported 36/48. The reviewer found that a projection shared its parent list
with the expected graph. Reversing the observed parent list also reversed expected
parent order in 12 diamond graphs. At `a57702c1` the reviewer copied that
projection first. [Both corrected runs](review/results/probes-v2.json) matched
48/48, with unchanged request and candidate output digests. Twelve H9 controls
reuse public inputs. The other 36 are new regressions. None is counted as
unseen generalization evidence.

The independent reserve stayed closed. This record makes no acceptance,
holdout, action, false-positive, production sensitivity or deductive proof
claim. The [C0 transfer limitations](../FINAL_REPORT.md) still apply. Future
integration would require separate evidence and review.
