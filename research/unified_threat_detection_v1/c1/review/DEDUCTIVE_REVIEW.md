# C1 · independent deductive review

**ACCEPT the 14 registered model propositions.** The [frozen obligations](PROOF_OBLIGATIONS.md)
were compared with the typed model and statements at `07454101` before
reviewing the proofs at `a2f62386` and `74eb945a`. [Independent replay](lean_replay.py)
uses pinned source bytes, no candidate runner, an empty build directory and
the 4.37.0 toolchain hashes recorded in the read-only H1 registry. It compiles
only these reviewed files, instantiates each expected proposition, requests
its transitive axiom report, and checks the corresponding exported theorem's
actual type reference and proof expression. It then compares the standalone
lean4lean import count to the complete export inventory.

Two fresh [recorded replays](results/lean.json) matched, including every
export digest. All 14 types matched. Of the 14 proofs, six use no axioms,
five use only `propext` and three use `propext` and `Quot.sound`.
`Classical.choice` was permitted and unused. Each nonempty replay below
includes the four quotient primitives, grouped as one by this importer.
The combined export shares supporting declarations across cards.

| Export | Definitions | Theorems | Inductive groups | Axioms | Quotient group | Checked | Bound targets |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| H8 | 209 | 100 | 47 | 2 | 1 | 359 | 8/8 |
| H9 | 148 | 149 | 29 | 2 | 1 | 329 | 6/6 |
| Joint | 276 | 200 | 53 | 2 | 1 | 532 | 14/14 |
| Without `branchPair` | 275 | 199 | 53 | 2 | 1 | 530 | 13/14 |

The last row is a legitimate smaller export. Its standalone import succeeded
and the independent inventory rejected it as a full replay. A positive
declaration count alone is insufficient.

## Scope of the evidence

* **H8.** A sort-indexed bijection relabels a typed report, including epoch
  and object identifier. PID, start, version, phase, claim, coverage and clock
  data are retained. Distinct generations stay distinct. Image membership is
  checked both ways using the inverse. The origin argument transports each
  actual parent derivation. The path argument transports each directed step
  of a nonempty dependency path, then reflects it through the inverse. Acyclicity
  is preserved. `Key.token` is an abstract label. Wire-level zero sentinels,
  validity of input records, custody of roots, coverage certification and
  closed-stream behavior require separate evidence.
* **H9.** Structural existence supplies the other sequence child when
  constructing a witness for a possible effect. Induction on execution
  derives the reverse inclusion. Filtering preserves ordered occurrences,
  including equal values distinguished by their preceding and following
  retained lists. Both branches of the skip/write pair and equal skip arms
  have explicit witnesses. This result applies to the abstract grammar at
  all finite depths. Only the registered depth-two interface is scored.

These checks do not establish a refinement from Python to Lean, the behavior
of a production parser or a new H1 gate. The independent script is for the
pinned, read-reviewed formal artifact only. It has no general submission
interface. It requires the published commits and the registered local compiler
distribution under the default Elan directory.

```sh
python3 -IBS research/unified_threat_detection_v1/c1/review/lean_replay.py --output lean.json
```

## Comparator cross-check

The separate [sandboxed comparator receipt](../proofs/receipt.json) at
`68cf0a96` records success for all six named kernels, statement comparison,
axiom checks and standalone import. Its larger export explicitly requests
the comparator's primitive inventory and **all three** permitted axioms.
Requesting the same sequence of targets from the reviewer's independent
`Check.lean` build produced 1,917,809 bytes, SHA-256
`8d089e466523a3af84ef0abe2b6215d780c72dfd4f79a35489bcfe0304300e7e`,
identical to the recorded comparator export. The standalone importer checked
769 declarations. The 532-declaration joint review export above uses only
the four quotient primitives and the 14 named theorems as roots. Its
dependency analysis excludes unused permitted axioms. The reviewer did not
rerun all six kernels. The separate checks agree on the same proof terms.
