# Additional H8 and H9 checks after C1

**30 December 2026 UTC. Public development cases only.** The C1 answers
and decisions are already known. Use the [fixed adapters](../c1/PROTOCOL.md)
and [H9 operational oracle](../c1/review/h9_truth.py) at `12a4d50f`.
Do not change those implementations or the study denominators. Use direct
calls on synthetic values. Do not read the reserve or run a fixture
program. Treat every generated family as exposed in any future overlap
audit. These checks make no claim about unseen performance, confinement,
timing, production events or H10–H14.

## H8

The original public cases vary many factors but share a dependency
pattern. Enumerate every subset of the 16 ordered pairs of **four labelled
vertices**, including self loops. For each graph use two separate inputs.

1. Place the adjacency in typed operation dependencies with a separate
   report and origin per operation. Compare direct edges and strict
   reachability. Repeated deliveries must add no report.
2. Place the same adjacency in report attribution, with one operation and
   a distinct origin for each source. A relay credits exactly the source
   vertices that reach it. Require zero activity edges and paths.

Use reversed delivery and a duplicate, overlapping coverage and a common
cue. Compare the complete graph returned on success. Use a Boolean
transitive closure independent of the adapter's topological traversal.
A positive-length return path to any vertex requires an invalid result.

Each interpretation has 65,536 inputs. Every finite acyclic graph has a
source. By inclusion–exclusion on the designated sources, with `A(0)=1`,

$$
A(n)=\sum_{k=1}^n(-1)^{k+1}\binom nk 2^{k(n-k)} A(n-k).
$$

Only the edges from these sources to the other vertices are free before
choosing the remaining acyclic graph. This gives 1, 3, 25 and **543**
acyclic graphs for one through four vertices. Require 543 exact graphs
and 64,993 invalid replies in **each** interpretation.

## H9

Use the 885 registered trees of depth at most two. A run visits at most
two branches. Try every bit string of length zero through three on every
tree, including all incomplete choices and one length beyond the maximum.
Compare to the original independent worklist semantics. Require 2,163 exact
executions and 11,112 null replies out of 13,275 inputs.

For every valid execution with `m` effects, enumerate all `2^m` subsets
of **positions**, including repeated effects and an empty list. The
observer receives only the selected completion records. Expect the
corresponding ordered subsequence. Count each execution and position mask
once even where their visible lists coincide.

If `W(d)` counts such pairs and `N(d)` counts programs through depth `d`,
then `W(0)=5` and `W(d+1)=5+W(d)^2+2N(d)W(d)`. Sequences multiply mask
counts. Branches choose one side and leave the other program arbitrary.
With `N(0)=3` and `N(1)=21`, require **6,125** exact observations.

## Checks on the checks

Make the first failing input reproducible by its interpretation and mask,
or program index, choices and visible positions. Reject a false graph, a
missed cycle, a wrong origin, a spurious dependency from a relay, a
discarded extra choice and an observation that changes order. Retain
separate denominators. These are related synthetic inputs, so adding them
to C1 or treating them as independent field observations would mislead.
