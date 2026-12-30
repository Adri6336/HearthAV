# H2 · composition of the bounded checks

The [CBMC jobs](../README.md) check local C operations and continuation
boundaries. Eight additional Lean statements explain how to use them.
The first [seven claims](H2/Contract.lean) were committed at `6ed4c937` and
their [proofs](H2/Solution.lean) at `0bc962f1`. Review prompted the additional
[fixed-address statement](H2/FixedContract.lean) at `8d4e0c2a` and
[corollary](H2/FixedSolution.lean) at `70f74a36`. The seven originals are
unchanged. These are supplementary mathematical checks outside the
four-core CBMC budget.

| Result | What it establishes | What still has to come from the C model |
| --- | --- | --- |
| `byteLoop` | Early exit agrees with equality of all bytes in the interval. | The host loop implements this recursion. |
| `blockLoop` | With the local step law, induction over the remaining blocks gives exact equality through the final 0–7 bytes. | [Step](../proofs/step.c) covers the accumulator's zero status at each aligned cut and the residual code. |
| `boundedComparison` | Both recursions agree through 4,096 bytes with at most 512 full blocks, followed by the residual check. | The extracted transition corresponds to the compiled source. |
| `tagExact` | Equal tags preserve terminal versus continuation, the suffix offset and all five flags. | [Front](../proofs/front.c) checks an actual offset of 1–127. Lean encodes the offset minus one in `Fin 127`. |
| `substitute` | The same query and pointwise equal result functions preserve equal answers. | [Version](../proofs/version.c) compares return values and leaf pointers. |
| `prefixExtension` | Agreement on every short prefix implies agreement after arbitrary extension for two functions local to that prefix. | Locality is a premise. Reduced-object safety, absence of size dependence and faithful extraction need review. |
| `readBounds` | The arithmetic bounds of 160, 278, 295 and 4,096 bytes follow from the length limits. | The reviewed path formulas account for each read. |
| `fixedSubstitution` | Even when just one side consults the continuation, equality for every shared Boolean and agreement at the fixed address suffice. | [Relative](../proofs/relative.c) checks offset 17 whenever Python is called and tests a shared arbitrary Boolean. |

In the last case, replacing either answer function by its value at the
fixed address preserves the result even when that side makes no call.
The two constant answers agree. This closes the case that equal query
presence alone would miss. No theorem parses or verifies the correspondence
of C source, compiler output and the Lean definitions.

## Replay

Use a full trusted checkout with the pinned [H1 toolchain](../../README.md).
Only the first command works without Lean and Bubblewrap.

```sh
p=research/hearthproof_v1/h2/bridge
work=$(mktemp -d)
python3 -IB "$p/test_bridge.py"
python3 -IB "$p/verify_bridge.py" > "$work/first.json"
cmp "$p/receipt.json" "$work/first.json"
python3 -IB "$p/verify_extended.py" > "$work/extended.json"
cmp "$p/extended.json" "$work/extended.json"
```

Two executions of each checker agreed. The [first receipt](receipt.json)
covers 1,551 declarations. The [extended receipt](extended.json) covers
1,555. Each requires six kernel results, a second export with the exact
named propositions, and a standalone import. Only temporary reference
modules contain comparator placeholders. The same three standard axioms
are permitted as in H1. The two runs are nested sets of claims, so the
combined count is eight.

Early development required correcting the empty interval proof and
qualifying the natural-number minimum lemmas. One direct export used an
unconfigured default Lean path. The first sandbox run reached the receipt
check but failed the declaration count. A Lean arithmetic dependency
included the safe opaque definition `String.Internal.append`. The
[shared research checker](../../../unified_threat_detection_v1/c1/proofs/verify.py)
now validates its body and counts it. The prior attempt received no
credit. The H1 gate and the original [Unified proof
receipt](../../../unified_threat_detection_v1/c1/proofs/receipt.json) remain unchanged.
