# H2 · Independent review of composition and kernel controls

30 December 2026 UTC. **ACCEPT the eight conditional Lean statements
and the four published regression records within the limits below.**
This supplements [the original solver review](REPLAY.md). The additional
checks have their own costs and supply no H3–H7 result.

## Direct proof replay

The reviewer checked the seven [statements](../bridge/H2/Contract.lean)
at `6ed4c937` and [proofs](../bridge/H2/Solution.lean) at `0bc962f1`
against the integrated tree at `21eb97e7`. The
[eighth statement](../bridge/H2/FixedContract.lean) at `8d4e0c2a` and
[proof](../bridge/H2/FixedSolution.lean) at `70f74a36` keep the original
seven intact. Both sets were built twice in fresh directories with the
H1-pinned Lean 4.37.0 toolchain, directly from source without Lake or
the candidate checker. A separate Lean module checked each proof at its
expected type. The reviewer also decoded the exported theorem
names, type constants and proof references, and checked exact declaration
counts with standalone `lean4lean`. All runs agreed.

| Targets | Export roots beyond the quotient primitives | Declarations | SHA-256 |
| ---: | --- | ---: | --- |
| 7 | Targets | 1,542 | `a4d043f06ca365b53813ec4447ca606b845cccd36b801d2f85c214e0a315bdd4` |
| 7 | Targets, permitted axioms and comparator primitives | 1,551 | `62edf701061ebca2a45e523ab8f4830a37017e7543790e4520c1c8a6fc041178` |
| 8 | Targets | 1,546 | `a385f2f83afd81b558883f72c29847234d8b6da269268912039edadb3cd20813` |
| 8 | Targets, permitted axioms and comparator primitives | 1,555 | `3c2c3625c58ed06a672d72e22065618baa6721eb27d1cdf63f04e23f7f823acd` |

The larger exports match the [first](../bridge/receipt.json) and
[extended](../bridge/extended.json) receipts at `9ccf7d80`, including
5,813,318 and 5,823,064 bytes respectively. The six comparator outcomes
are author evidence. The independent runs used Lean and standalone
`lean4lean`. Dropping the last named target yielded a valid smaller
import for each set. In particular, omitting the eighth reproduced the
seven-target digest exactly. Success of an import alone cannot establish
target coverage.

Each `#print axioms` closure contained only `propext` for `substitute`,
`prefixExtension` and `fixedSubstitution`. The other five additionally
used `Classical.choice` and `Quot.sound`. The sole opaque dependency,
`String.Internal.append`, had a safe declaration with type and value.

## Interpretation

* The byte and block inductions imply agreement through 4,096 bytes,
  including an empty residual, under the supplied step law. Relating
  the C accumulator's zero status to the Boolean step remains a source
  review obligation.
* Tag equality preserves the terminal result or suffix offset and all
  five flags. The matching-query lemma fits the version check. Review
  found that [the relative check](../proofs/relative.c) constrains offset
  17 only when a call occurs. It need not establish equal call presence.
  The eighth statement covers this case. On each side an absent query
  ignores its answer, and any actual query uses the fixed address. Equal
  runs on both shared constant bits and equal answers at that address
  then suffice.
* The prefix result assumes locality of both functions. The arithmetic
  bounds 160, 278, 295 and 4,096 depend on the reviewed read formulas.
  Faithful C extraction, immutable map values, pointer semantics,
  compilation and kernel behavior remain outside the Lean proofs.

To reproduce the two smaller exports from a trusted checkout with the
pinned toolchain and full Git history, run the following from its root.

```sh
set -eu
p=research/hearthproof_v1/h2/bridge
work=$(mktemp -d)
git archive 9ccf7d80 "$p" | tar -x -C "$work"
cd "$work/$p"
export PATH="$HOME/.elan/toolchains/leanprover--lean4---v4.37.0/bin:$PATH"
export LEAN_PATH="$PWD"
for m in H2/Contract H2/Solution H2/FixedContract H2/FixedSolution
do
  lean -DwarningAsError=true -o "$m.olean" "$m.lean"
done
for config in contract.json fixed.json
do
  set -- $(python3 -IBS -c 'import json,sys
c=json.load(open(sys.argv[1]))
print(c["solution_module"], *c["theorem_names"])' "$config")
  module=$1
  shift
  leanexport "$module" -- Quot Quot.mk Quot.lift Quot.ind "$@" > export.ndjson
  lean4lean --import export.ndjson
  sha256sum export.ndjson
done
```

## Kernel evidence

The [receipt](../kernel/receipt.json) at `17271f67` is unchanged in
`21eb97e7`. Independent reconstruction of the 55 selected entries at
`ab51cb48` used Git blob bytes, paths, executable bits and the licence
link target. The resulting SHA-256 was
`945b66d13804d3bdbe5f3799f0a88030021914d61051d189774088f96ffdd3c9`.
The driver and all five local support files also matched their pins.
Only `check-shield.py`, `core_guest.py` and `sensor_guest.py` differed
from `46fcaa8e` in that selection. The changes enable optional KVM,
stage the executor and flat runtime dependencies, report guest identity
and raise the sensor fixture from five to twenty changes. The guest
checks that count against the unchanged correlator threshold.

Four distinct boot UUIDs and log digests correspond to alternating
active and unavailable configurations on `6.8.0-163-generic`. Both
active records include LSM and denial success. Both unavailable records
include the service refusal control. All four preserve ordered sensor,
extended, job, watchdog and final success markers with exit zero.
The review checked the staging code and public records only. It did
not access private logs, attest or repeat the boots, or establish
kernel correctness beyond these recorded controls.
