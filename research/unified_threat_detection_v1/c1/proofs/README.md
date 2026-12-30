# C1 mathematical checks

The [independent obligations](../review/PROOF_OBLIGATIONS.md) preceded
the [model](C1/Model.lean), [statements](C1/Statements.lean) and
[14-name contract](contract.json) pinned at `07454101`. The proof terms
were committed separately in `a2f62386` and `74eb945a`.

## Meaning of the results

- [H8](C1/H8.lean) proves eight properties of a typed history under a
  bijection for each identifier sort. Report membership is exact, no report
  is invented, generations stay distinct, and the phase, timestamps,
  half-open coverage, bin membership, credited origins and labelled edges
  are preserved. The two directions for nonempty reachability preserve
  cycles as well as acyclicity. PID, start time and object version stay
  fixed. Identifier tokens are abstract natural numbers. Correct parsing,
  sentinel treatment and evidence authenticity are external assumptions.
- [H9](C1/H9.lean) proves six properties for arbitrary finite terms built
  from read, write, skip, branch and sequence. Execution is possible for
  every term. A possible effect has an execution witness, and every executed
  effect is possible. Projection preserves order and multiplicity, with a
  prefix and suffix witness for each retained occurrence. The example
  `branch skip write` admits distinct executions which look identical
  under write masking. An empty observation cannot establish absence.

The results concern relations in Lean. They do not prove the Python
implementations refine those relations, or that an online sensor is complete.
The [public campaign](../README.md) and [independent decision](../review/DECISION.md)
provide separate finite implementation evidence.

## Independent replay

Run from a full Git checkout on the trusted Linux x86-64 lab host. The last
two commands need the pinned Lean 4.37.0 tools and working unprivileged
Bubblewrap isolation used by [H1](../../../hearthproof_v1/README.md).

```sh
p=research/unified_threat_detection_v1/c1/proofs
work=$(mktemp -d)
python3 -IB "$p/test_verify.py"
python3 -IB "$p/verify.py" > "$work/receipt.json"
cmp "$p/receipt-v2.json" "$work/receipt.json"
```

[verify.py](verify.py) takes no outside proof inputs. It checks the Git
history and input bytes, creates a disposable project, runs the paranoid
comparator, then checks a second export and a standalone kernel import.
Temporary placeholders belong only to the comparator's reference module.
The solution imports the two reviewed proofs. The [receipt](receipt.json)
binds every exported theorem to its expected proposition, a proof term
and the complete declaration count.

The comparator completed six kernel checks. Its explicit built-ins and
three permitted axioms produce 769 checked declarations in the standalone
replay. The [reviewer's minimal export](../review/DEDUCTIVE_REVIEW.md)
required 532 and confirmed actual axiom use. Six proofs use none, five
use only `propext` and three use `propext` with `Quot.sound`.
No target depends on `Classical.choice`. Both approaches reproduced the
larger export when supplied the same root list.

## Development record

Initial H9 compilation required fixing product syntax, Boolean
simplification and deprecated lemmas. An early comparison omitted dependent
modules from the Lake roots. It received no credit. The accepted build
uses the complete `C1` root. The declaration inventory counts a single
quotient group and each explicit axiom separately. Counting four quotient
entries and omitting three axioms happens to give the same total here.
A kernel can also accept a smaller valid export with one target missing.
The inventory and [negative tests](test_verify.py) therefore check the
specific goal and proposition bindings independently of the total.

The [second receipt](receipt-v2.json) preserves every field of the
[original](receipt.json) except the research checker's digest. The
additional H2 arithmetic proofs exposed an uncounted Lean library
`opaque` declaration. The shared checker now requires a safe definition
with both type and body in the export. Two new H8/H9 runs reproduced all
14 targets and the original export digest. The H1 verification tool was
unchanged.
