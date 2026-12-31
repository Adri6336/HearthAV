# Independent architecture review of the clipboard follow-up

31 December 2026 UTC · Static review of `f930ee890e415bba4515bedb4c6c2a143cd19fdd` through `4201d1f56537e45b7e04c76ade87e00f8cad7ef2`

**Disposition.** I found no architectural blocker or new mandatory ADR trigger. Proposed ADR 0009 explicitly covers clipboard classification. ADR 0010 addresses the Rust metrics extractor. A brief addition to 0009 would document the extra reuse and its controls. No change to 0010 is warranted.

## Scope and behavior

- Only `hearthshell_gate.py` changes in production. The graph shows six transitive dependents among 175 Python modules (3.43%, below 15%). The six product paths including generated files reach CIRS Tier 2 by count. Ownership stays with `bash_inspector`. The service-sandboxed count increases by 21 lines. The privileged-kernel count remains 147,460. There is no new interface, parity regime, privilege or budget change.
- Grouping reuses facts about adjacent prepared lines. The inner loop still advances the operator and path state for every copy. Unicode sets cover bounded chunks for an existence test. Ordered text still determines the result. Fence and fetch prechecks use necessary conditions, and the YAML prompt check precedes block-body skips.
- **Minor correction.** The two-scan claim in `_has_smuggled_fetch_linear` omits the new whole-text search. A positive precheck can be followed by both per-line searches. The work remains linear.

## Evidence limits

The plan at `2f0f3e43` precedes the gate edit. The frozen tip contains focused expected-result tests and a plan. It establishes neither measured improvement nor complete equivalence. The historical parser fingerprints include the gate decision. Separately compare normalization and notes, and segment extraction and status, as registered. Retain repeated and alternating lines.

Each H2b case measures classification against 150 ms. The separate 250 ms alias case includes translation. Keep misses visible alongside paired wall and CPU times. Earlier controls and AM-23 evidence cannot establish these outcomes. I inspected source, tests and ledgers only. This review does not replace the planned Law 4 and Law 5 checks or maintainer disposition.
