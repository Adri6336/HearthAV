# H2 v1 · independent functional challenge

Registered before candidate freeze, 30 December 2026 UTC. Use baseline
`46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2`. The [pins](test_contract.py)
refer to unchanged [P-B](../../redteam/pb/README.md) data and LSM sources.
The [hypothesis](../../../proposals/hearthproof_v1/hypotheses.json) and
[protocol](../../../proposals/hearthproof_v1/STUDY_PROTOCOL.md) control the decision.
The reviewer owns this specification. The prover owns the harness and evidence.

## Domain

Read [spec.h](spec.h) after the pinned unified `gate.h`. Model the two source
arms once each on little-endian LP64, 8-bit bytes, 32-bit integers and the
stated Linux widths. All inputs are immutable, readable throughout the call,
and independent. This includes the map contents across a volatile reload.
No racing updates, kernel interaction, inferred filesystem semantics, helper
effects or compiler-equivalence claims are in scope.

* Paths and literal buffers contain 4,096 arbitrary bytes. Comparisons must
  include embedded zeros, bytes after them, all unsigned byte values and
  exact ends. A probe using a shorter literal must supply all bytes read.
* The policy holds 128 arbitrary home bytes. A well-formed enrollment counts
  its trailing slash in the length. The byte-level specification also covers
  malformed buffers. `home_len`, `core` and `readers[0].ino` span their declared
  unsigned widths. Only zero/nonzero of the last two affects the result.
* Execute, write and read are independent booleans, including all simultaneous
  combinations and all false. UID and mode range over all unsigned 32-bit
  words. No string, type or permission prefilter is allowed.

## Obligations

Compare each implementation with the corresponding independent oracle. Include
defined evaluation, pointer bounds, successful loop unwinding and exact results.
Separate predicate cases from the scope-valued classifier.

| Code | Reference | Required result |
| --- | --- | --- |
| `hearth_streq` | `spec_compare` | Pointwise equality of the first *n* bytes for every *n* from 0 to 4,096 inclusive |
| `home_prefix_match` | `spec_home` | Equality up to min(*n*, 128) including *n* = 0 and 128, with saturation for larger unsigned lengths |
| `unsafe_managed_image` | `spec_unsafe` | Eligibility requires no writer, owner zero, regular type and neither group nor other write bit. Return its negation. |
| `is_quarantine_path` | `spec_quarantine` | A matching home of length 1–127 followed immediately by the exact quarantine prefix including its last slash |
| `is_python_site_persist` | `spec_python` | Zero to seven version bytes from digits, dot or lowercase t, then the site-packages directory. Accept an exact customization file or a leaf ending in .pth. A slash before the first NUL rejects. Exhausting 256 leaf bytes without either accepts conservatively. |
| `classify_access` | `spec_classify` | Exact scope, including managed external-media and temporary execution precedence, home gating, launch versus general checks, native messaging before browser and write-only parent scopes |

The classifier table in the oracle partitions protected resources by scope.
File means a literal including its terminator. Tree means that file or a
prefix ending in slash. Plain prefix implies neither an implicit component
boundary nor a terminator. No global claim about real paths or the wisdom of
the policy follows from equivalence. The spec uses no production predicates.

Compositional checks must identify the cut points, prove the replacement
contracts on the full reachable input ranges and justify every reduction.
A finite list of literal lengths, managed profiles, suffixes or chosen home
offsets cannot establish the unrestricted contract by itself. Any assumption
that narrows a quantifier belongs in a separate result with its own bounds.

## Decision rule

1. Require 6/6 complete CBMC discharges on both source arms within 120 s
   wall time on at most four cores. Record job coverage, exact tool digest,
   timeouts, assumptions, preprocessing and per-property statuses. Report
   proof and mutation timings separately and also give the combined wall
   time. Failing safety checks, skipped jobs, missing coverage, nonzero clean
   exits or incomplete unwinding preclude a pass.
2. Score the entire 22-case P-B set. Each designated arm must have the
   expected pristine output and a specific failing assertion with a concrete
   CBMC counterexample attributable to the declared change. A timeout,
   unrelated failure or a false rejection of the one-argument twin earns no
   credit. Keep the case denominator separate from the number of arm checks.
3. Require zero host and KVM LSM regression failures. A CPU compile selecting
   the BPF source arm does not exercise kernel verification. Record the actual
   scope of each run. An unavailable layer remains open.
4. Preserve first discrepancies, rerun deterministic checks, and independently
   exercise at least 12 fresh synthetic pairs after candidate freeze. Record
   the fresh checks separately from the seeded denominator. Additional checks
   cannot compensate for an unmet primary endpoint.

For the pre-freeze calibration, run
`python3 -IBS research/hearthproof_v1/h2/review/test_contract.py -v` from the
repository root. It substitutes the oracle for all six operations in the C0
argument marshaller in memory. All 44 expectations matched in the initial
host run. This establishes calibration only. No candidate or mutant was
graded in that check.
