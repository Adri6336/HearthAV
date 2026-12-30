# C1 v1 · independent deductive obligations

Registered 30 December 2026 UTC before proof implementation against
`46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2`, the [proposal](../../../proposals/unified_threat_detection_v1/STUDY_PROTOCOL.md)
§§4–5 and the candidate interface frozen in `fadde848`. These statements are
independent of the finite score. Explicitly record definitions, theorem
names, hypotheses and trusted axioms. Use pinned Lean 4.37, no holes, custom
axioms, native evaluation or assumed conclusions. Retain source digests,
compiler and independent checker results. Record failures separately.

## H8 · representation

Quantify over well-typed, complete histories and a generation-preserving
typed bijection. State the source and image constructions. Each identifier
sort has its own injective map and inverse on its image. A transparent
identity instance is valid for the registered adapter.

1. Preserve **and reflect** membership of report facts under the map. Keep
   report and operation identifiers, plane, phase, predicate and Boolean value,
   full subject (epoch, PID, start), object (identifier, version), event and
   arrival times, coverage, origin or parent references and cue. Prove that
   two different generations cannot collapse. Preserve the derived minute
   and readiness under unchanged clocks and the names of credited origins
   under corresponding renaming. If roots or certified intervals are inputs,
   state that their validity is assumed.
2. Map an operation edge `(u, kind, v)` to precisely the renamed directed
   edge with that kind. Prove the converse on the image. A report-parent
   reference is distinct from an operation dependency.
3. Define reachability using a **nonempty** finite path of directed operation
   dependencies. Prove preservation and reflection by induction or an
   equivalent constructive argument. In particular, strictness of an acyclic
   input is preserved. Neither timing nor unrelated equal identifiers can
   add a causal path. Assuming the desired closure equivalence is circular.

This concerns the typed history map. Parsing, completeness checks, rejecting
cycles or contradictions, exact temporal boundary cases, and construction of
the Python graph require independent executable evidence. No theorem about
wire delivery, trusted attribution or actual kernel events follows.

## H9 · capabilities and observations

Use the registered ordered grammar. Define an execution as a derivation with
a complete ordered effect list. Skip is empty, read and write are singleton
effects, sequencing concatenates both lists, and the two branch rules select
one child each. Keep different choices even if their lists coincide.

1. Establish that every supported program has at least one execution.
   Define static membership structurally by the corresponding leaves and
   union for both constructors. Prove that an effect is possible **iff**
   it occurs in some execution. In the sequence case explicitly obtain the
   execution witness for the other child. Merely postulating an arbitrary
   execution relation inside the may-set does not prove correspondence.
2. Define observation from an executed list by full visibility or removal of
   every write. Prove exact full-list equality, ordered retention of all
   visible occurrences including repetitions, and the absence of masked
   writes. Prove that every observed occurrence has an executed witness and
   that observed ⊆ executed ⊆ possible. Distinguish list equality from set
   inclusion.
3. Exhibit both derivations of `branch(skip, write)`. The write is possible
   even in the empty execution. Masking the nonempty execution yields the same
   empty observation as the empty execution. No inference of completion
   from mere possibility is licensed.

An unrestricted structural induction implies the depth-two instance. The
exact counts, choice multiplicities, unknown syntax controls, visible-only
interface and comparison to the existing analyzer are separate executable
obligations. Theorems concern the model. Any assertion that they verify the
Python implementation needs its own refinement argument.
