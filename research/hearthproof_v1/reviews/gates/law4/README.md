# Independent Law 4 review of the optional mount gates

**ACCEPT for the AM-38 calculation and the helper behavior tested here.**
This judgment covers `6041cee670ec769768b95f9844b3054f9e5d0e89` to
`e7826f1957a9e83a8854b22ba38b0ef6ca56a606` on 31 December 2026 UTC.
I reviewed the frozen code and ADR 0011 without implementing the changes.
I fixed the [controls](controls.json) after reading the source and before
executing the tests. They are public, source-informed fixtures.

## Findings

- [Independent unit census](inventory.json) counted all 27 tracked units,
  22 services and 12 services with explicit capabilities. The unchanged
  evaluator agreed. All 12 retained no-new-privileges. Strict protection
  rose from 10 to 12, moving the target from fail to pass. The scalar
  stayed at 1.0 and the veto passed on both sides. Only the helper command,
  standard input and protection setting changed in the two service sections.
  Both frozen shield binaries rebuilt byte for byte with GCC 11.4.
- [Startup and event checks](results.json) accepted all four matching
  unit/helper combinations and refused all four mixed combinations.
  The ordinary shield route remained distinct. All 38 candidate setup
  fixtures met their expectations, including eight valid cases. I checked
  the root identity, manager table, directory ownership, volume flags,
  mount identity and the descriptors retained after directory selection.
- All 32 paired synthetic event sequences matched, including interrupted
  I/O, cancelled requests, overflow and stale events. Each side produced
  47 denials, 21 allowances and three cancellations. Each of the 71 event
  descriptors closed once. The reply and gap counters agreed on all three
  paths. Source order places identity and filter setup before replies.

**Accounting caveat.** The registered privileged C count fell from 10,013
to 10,012 lines. The three production files touched by the change totalled
1,136 lines before and 1,138 after. Both manifests omit the execution
helper `confinement/exec-gate/gate.c` from the explicit C list used by
`compute_tcb_loc`. Its three added lines explain the difference. The new
shared header is counted. The registered metric alone cannot establish a
reduction across the entire privileged implementation.

## Scope and reproduction

The [review script](review.py) compiles selected sections of the frozen
sources with synthetic [accounts](arguments.c), [directory metadata](roots.c)
and [permission queues](events.c). The original inline input loop runs in a
single-iteration wrapper. Status 3 is the fixture's ordinary shield route
marker. The [inventory script](inventory.py) also compiles the unmodified
helpers without launching them. No host permissions, services, network or
live fanotify groups were used. Actual manager descriptor delivery, privilege
drop, kernel filtering and recovery need separate guest evidence. This review
grants no deployment or release approval.

Use a full local history on Linux with Python 3.10, GCC, development headers
and binutils. From the repository root set `review` to this directory.
Binary hashes may differ with another toolchain.

```sh
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/inventory.py" > "$out/inventory.json"
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/results.json"
cmp "$out/inventory.json" "$review/inventory.json"
cmp "$out/results.json" "$review/results.json"
```
