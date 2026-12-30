# Bounded confinement checks and the limits of observable evidence

**HearthAV · HearthProof v1 and Unified Threat Detection v1 · 30 December 2026 UTC**

[HearthProof notebook](../hearthproof_v1/LAB_NOTEBOOK.md) ·
[Unified notebook](../unified_threat_detection_v1/LAB_NOTEBOOK.md) ·
[Earlier H1 and C0 results](2026-12-30_HEARTHPROOF_H1_AND_UNIFIED_C0.md)

## Decisions

The confinement study found agreement for six specified C contracts under
explicit bounds. The observation study recovered the required relations on
all complete public histories and identified every registered single defect.
The capability study distinguished what a program could do from what a
particular execution did and what an observer could see.

| Card | Decision and level | Evidence that supports it | Remaining boundary |
| --- | --- | --- | --- |
| H2 | Accept the bounded C obligations at V1 | Ten compositional checks, 22 paired changes, eight conditional mathematical results and guest regressions | The C source extraction, memory model and translation to the kernel still require trust. |
| H8 | Accept the public adapter replay at V0 | 1,024 complete graphs, 1,024 defect twins, 64 time cases and eight separate model proofs | The model presumes typed input. Real transport and field availability constrain its use. |
| H9 | Accept the public interpreter replay at V0 | 885 programs, 2,163 derivations, 4,326 projections, 885 unsupported controls and six separate model proofs | The language is finite at the test bound. A proof relating the Python implementations to Lean is still missing. |

No card grants authority to block, quarantine or act on a record. No
private challenge data entered these results. The empirical findings have
no deployment-rate interpretation.

## 1. Which code was measured?

The [HearthProof](../proposals/hearthproof_v1/STUDY_PROTOCOL.md) and
[Unified](../proposals/unified_threat_detection_v1/STUDY_PROTOCOL.md)
protocols and the original C0 observation matrix stayed fixed. The
programmes ran concurrently from `46fcaa8e`. The C headers in the solver
also match the H2 proposal revision `41751896`. Separate worktrees kept
candidate implementation, reviewer-owned truth and integration apart.
This is process separation on a shared machine. It provides no hardware
attestation or independent custody of unseen challenges.

An RV-A-05 failure at `68b4324a` required an immediate, separate repair.
A manual header could suppress a previously composed scanner finding.
[The change](../../HearthAV/docs/adr/0007-manual-http-call-evidence.md)
retains supported HTTP call evidence across raw views. The [paired
review](../refinement_audit_v1/rv_a_05/README.md) found 52/52 expected
outcomes and no output changes across 7,801 local system manuals per engine.
The original 40-case refinement comparison retained five flagged benign
examples in each engine. The sample gives no estimate of real-world accuracy.

To keep experiments comparable, the original H8/H9 run kept its pinned
pre-repair source set. After those results were committed and reviewed,
`955ad162` integrated the scanner branch into the study branch. A separate
repeat changed exactly two of the 18 production and lab dependencies used
by the experiment. The [source check](../unified_threat_detection_v1/c1/history.py)
binds each run to its own revision.

## 2. H2 and the confinement policy

The [independent specification](../hearthproof_v1/h2/review/README.md)
precedes the solver inventory. [CBMC 6.11.0](../hearthproof_v1/h2/TOOLCHAIN.md)
checks the host and `__bpf__` preprocessor arms using little-endian Linux
LP64, stable policy contents and readable path objects of up to 4,096 bytes.
The home field has 128 bytes. Comparison lengths include zero, and bytes
after an embedded NUL remain arbitrary. Safety and unwinding assertions
stay enabled.

The six contracts address byte equality, home-prefix equality, managed
image eligibility, the quarantine directory boundary, Python site
persistence and the precedence of access classifications. The [bound
table and decomposition](../hearthproof_v1/h2/README.md) specify each
input, cut and continuation. The [original experiments](../hearthproof_v1/h2/NOTEBOOK.md)
record an unsuitable intrinsic model and timed-out attempts. The accepted
configuration checks local transitions and continuations. It models the
fixed-width copies through checked C `memcpy`.

| Four-core pass | Total seconds | Evidence retained |
| --- | ---: | --- |
| Candidate host | 43.160406 | [Raw solver archive and traces](../hearthproof_v1/h2/evidence/host/) |
| First CPU guest | 36.166196 | [Raw solver archive and traces](../hearthproof_v1/h2/evidence/regression/solver/) |
| Candidate host repeat | 31.192684 | [Digest and timing](../hearthproof_v1/h2/evidence/replays.json) |
| Independent host 1 | 42.356146 | [Review receipt](../hearthproof_v1/h2/review/replay.json) |
| Independent host 2 | 39.897039 | [Review receipt](../hearthproof_v1/h2/review/replay.json) |

All five finished within the registered 120-second budget. Each run had
54 jobs. Ten proof jobs, 22 pristine controls and 22 isolated seeded
changes produced 4,356, 13,815 and 13,667 property results respectively.
All 31,838 outcomes agreed across runs. Each of the 22 changes had at
least one attributable trace. The 37 expected failing arms represent those
same 22 cases. All 44 twin checks passed. The [independent review](../hearthproof_v1/h2/review/REPLAY.md)
also exercised 12 new pairs and 8,193 length comparisons per execution
under optimization and undefined-behaviour sanitization.

### What connects a step proof to a full comparison?

Let `ok` mean that the accumulated difference is zero. The checked
transition says that the next state is true exactly when `ok` is true
and the next block matches. At the last cut the residual compares zero
to seven bytes. Starting at zero gives a matching empty prefix. Induction
over at most 512 full blocks then establishes agreement with the host loop
through every allowed length, conditional on that transition law.

The [eight Lean results](../hearthproof_v1/h2/bridge/README.md) also address
tag identity, extension from a sufficient readable prefix, and substitution
of a checked continuation. Review identified the case where one side can
skip a lookup issued by the other. The eighth statement allows either side
to skip, provided all actual calls refer to the fixed location and both
constant-Boolean trials agree. The original seven are preserved. No
theorem proves that the extractor, compiler or loaded kernel exactly
implements those transition premises.

### What happened in guests?

Two user-space boots repeated the existing policy tests. The first also
ran CBMC. Four additional [kernel boots](../hearthproof_v1/h2/kernel/README.md)
covered the installed-in-guest C core services. Twice the active policy
produced the expected denial counters. Twice an unavailable hook caused
an explicit refusal to claim protection. All four also passed the common
sensor, job and watchdog checks. The kernel was `6.8.0-163-generic`.

Early guest builds lacked staging inputs, and the old test supplied only
five changes for a current twenty-document threshold. The repaired harness
uses the current source layout, checks the independent fixture count and
retains the original outcome checks. Pilot boots are excluded. No
workstation service or enforcement policy was altered by the experiment.

## 3. H8 and H9

The [reviewer](../unified_threat_detection_v1/c1/review/README.md) held
the histories, labels and scoring keys outside the candidate. The public
request stream was locked at `ab73af38`. The candidate harness froze at
`57e61fd8`. [Replies](../unified_threat_detection_v1/c1/evidence/commitment.json)
were committed at `6805247c` before independent grading. The
[full accounting](../unified_threat_detection_v1/c1/NOTES.md) separates
correctness from unsupported, unknown and invalid answers.

| Public unit | Expected and completed | Correct | Interpretation |
| --- | ---: | ---: | --- |
| H8 complete histories | 1,024 | 1,024 | Every required typed relation, dependency, credited origin and time bin matched. |
| H8 paired defects | 1,024 | 1,024 | Missing generation or coverage yielded 512 unknowns. Cycles or conflicts yielded 512 invalid results. |
| H8 time boundaries | 64 | 64 | Checked separately from the 1,024 histories. |
| H9 possible effects | 885 | 885 | Each set equals the union over actual modeled executions. |
| H9 derivations | 2,163 | 2,163 | Ordered choices remain distinct even when their effects coincide. |
| H9 observations | 4,326 | 4,326 | Full visibility recovered the ordered effects. Masking removed writes without inventing an occurrence. |
| H9 unsupported wrappers | 885 | 885 | Each returned unknown. |
| **Public total** | **10,371** | **10,371** | **1,397 unknown and 512 invalid answers were required.** |

A simple H9 example explains the practical limit. A branch may skip or
write. The complete runs differ, yet the observer that hides writes sees
an empty list in both. The static possibility of a write remains true.
Neither an empty visible list nor the capability alone settles whether a
write occurred.

The [restricted static comparison](../unified_threat_detection_v1/c1/review/results/static.json)
agreed on the 885 programs for the HearthShell syntax view and for two
ACG predicates. The lowering produced 858 distinct source strings. Public
ACG has no corresponding general effect-set query. The existing
[336-row field matrix](../unified_threat_detection_v1/evidence/fields.csv)
and [baseline replay](../unified_threat_detection_v1/FINAL_REPORT.md)
still show that current observable fields support zero of the 12 tested
end-to-end decisions.

The first supplementary grade was [36/48](../unified_threat_detection_v1/c1/review/results/probes-v1-failure.json).
The reviewer shared a parent list between the altered projection and the
expected graph. After separating those objects the unchanged requests and
candidate replies matched [48/48 twice](../unified_threat_detection_v1/c1/review/results/probes-v2.json).
Twelve comparisons reuse public H9 controls. None count as unseen data.

The [14 separate propositions](../unified_threat_detection_v1/c1/proofs/README.md)
cover typed relabelling, strict reachability, execution, projection and
occurrence witnesses. Combined with H2 there are 22 distinct supplemental
and Unified statements. Each accepted proof set passed six kernel checks
and a standalone replay. Checks share code and inputs. A successful
import of a smaller export alone could miss an obligation, so the research
inventory binds each required theorem to its proposition and body.

## 4. Repetition and timing

Each campaign used two host processes and two fresh KVM boots. Each boot
ran Direct and confined Phase-2 modes on two vCPUs and 2,048 MiB. Each
campaign measured 7,200 batches after 720 excluded warm-ups. These
represent 1,320 distinct batches including warm-ups. The workloads include
simple and stress pairs at 96, 128 and 256 KiB. Both campaigns had zero
measurements at or above 250 ms.

| Maximum batch | [Original](../unified_threat_detection_v1/c1/evidence/latency.csv) | [After scanner repair](../unified_threat_detection_v1/c1/postfix/latency.csv) |
| --- | ---: | ---: |
| Host | 84.133 ms | 37.683 ms |
| Guest Direct | 50.494 ms | 31.956 ms |
| Guest Phase-2 | 46.101 ms | 27.048 ms |

All twelve recorded streams matched on response bytes, static comparisons
and the benchmark corpus. The [repeat](../unified_threat_detection_v1/c1/postfix/README.md)
adds no new histories. Different background workloads preclude attributing
timing changes to the scanner repair.

## 5. Additional development checks

The public H8 comparison varied context, timing and identity while
reusing a common dependency pattern. A [separate exercise](../unified_threat_detection_v1/validation/README.md)
after the study fixed four labelled vertices and tried all 65,536
directed graphs, including self loops. The same adjacency was tested
once as operation dependencies and once as report attribution. Both
interpretations yielded 543 exact graphs and 64,993 invalid results.
Attribution to two sources preserved both origins without introducing
any causal path between activities.

On the original 885 H9 trees, every binary choice string up to length
three produced the expected result. The 2,163 complete choices replayed
exactly. The 11,112 remaining strings yielded unknown. Every one of the
6,125 execution and visibility-mask pairs preserved its visible
subsequence. They produced 31 distinct input lists for the observer,
all present in the original C1 comparison. The new coverage is the
association of each execution with every possible mask.

Two host processes produced the same receipt. These additional checks
are public development data. They do not increase the number of scored
histories or establish implementation correspondence.

## 6. Reproduction and open questions

Run from a full checkout with Git and Python 3.10 or newer. The first
command regrades the C1 archive and replays the public adapters. The
second adds the earlier C0 and H1 checks and needs a C11 compiler.

```sh
python3 -IB research/hearthproof_v1/scripts/verify_c1.py
python3 -IB research/hearthproof_v1/scripts/verify_evidence.py
```

Fresh solver, guest and Lean checks are described in the linked laboratory
guides. See the [integration validation](../hearthproof_v1/C1_VALIDATION.md)
for broader repository results and remaining failures.

The [sealed reserve](../unified_threat_detection_v1/fixtures/sealed/README.md)
remains closed. The public history set cannot stand in for an independently
controlled family split. The finite H9 enumeration already contains every
program at the chosen depth. A wider language or a new transfer domain
would require a separate registration. H10–H14 and the later HearthProof
cards remain open. A production decision would also require faithful field
transport, verified implementation correspondence and evidence under
real operating conditions.
