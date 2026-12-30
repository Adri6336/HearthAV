# H2 · Independent solver and boundary review

**The bounded source checks and the complete P-B battery passed.** This
milestone covers the solver endpoints of the [challenge](README.md).
The host and KVM LSM regression gate is separate. The subject is the two C
preprocessing arms of the pinned, unified, immutable policy.
No claim follows about compiler correctness, kernel loading or races.

The reviewer archived the [frozen driver](../run.py) from
`4cd80b133097476cbe153a07c6d96aba01ea3a4f`, the two policy headers and the
original P-B vectors, adding only [spec.h](spec.h) from `93917e52`. Two
fresh offline CBMC 6.11.0 runs used host CPUs 4–7. The candidate verifier
regraded both results. The additional [reviewer audit](audit.py) reads
the raw property packets and trace values directly, with no imports from
the solver driver or its grader. It verifies the registered property IDs
and descriptions, both source arms and the declared P-B arm pattern, signed
integer outputs, failure endpoints, statuses, time and CPU limits. The
solver's status message follows the property array in this version. An
initial audit draft assumed adjacency to the final result and stopped on
this field. The revised parser checks both the text and final statuses.

| Fresh run | Proof s | Mutation and clean s | Combined wall s | Passed jobs |
| --- | ---: | ---: | ---: | ---: |
| Reviewer 1 | 28.936855 | 13.347089 | 42.356146 | 54/54 |
| Reviewer 2 | 27.514115 | 12.324391 | 39.897039 | 54/54 |

[Receipts](replay.json) distinguish raw artifact hashes from the common
semantic digest. It covers generated source hashes, solver options, all
property identities, descriptions and outcomes, and trace summaries.
Timing, temporary source paths and ZIP timestamps vary. The two independent
runs and the candidate's 43.160406 s host run had the same semantic digest
`8d784da0272e8ca44040888662a75af79f546ad0ee4086bdc8129b38fe234e17`
and identical P-B trace summaries. The reviewer retains digest receipts
instead of placing duplicate full archives in the repository.

Each run has 4,356 proof properties, 13,815 pristine control properties
and 13,667 seeded-run properties. All returned a definite status. Only the
37 designated seeded witness arms failed as required. Each failure has its
named concrete trace and matching four-value output. All 44 mutation-arm
twin checks succeeded. The denominator is 22/22 detected cases. The 37 arm
observations are not additional independent cases.

## Composition review

The evidence combines machine-checked CBMC obligations with a human
composition argument. It is not one monolithic full-loop proof. The
following dependencies matter in addition to the per-job solver results.

* **Comparison.** `literal` checks both actual bodies through 64 bytes,
  including every policy literal and its terminator. For longer arrays
  let an aligned cut be *i* with 0 ≤ *i* ≤ *n* ≤ 4,096. The invariant is
  that the accumulator is zero iff every processed byte pair matched.
  Initially it is zero and the prefix is empty. On a full block, `step`
  takes any prior word (zero at the initial cut). The checked result
  `!diff` after the actual word update equals prior equality conjoined
  with equality on the next eight bytes. Alignment and bounds hold at
  *i* + 8. The number of complete remaining blocks strictly decreases.
  With fewer than eight bytes remaining, the checked residual code returns
  the same conjunction for the exact remainder, including zero. The host
  byte loop returns on its first mismatch and otherwise advances once per
  byte. Thus its prefix result obeys the same concatenation law. The
  extracted step, host-loop induction and concatenation argument are the
  bridge to all lengths. They do not depend on a terminator.
* **Home, image and quarantine.** Both home bodies run on arbitrary
  unsigned lengths and bytes. Both image tests retain full mode and UID
  widths. The quarantine prefix ends by byte 127 + 33 = 160. The harness
  uses an arbitrary object of exactly that size with pointer checks. Any
  4,096-byte path restricts to such a prefix. With no read beyond it, any
  extension produces the same answer. The volatile home-length reread
  assumes immutable map contents.
* **Python.** The prefix job compares both the returned Boolean and which
  pointer reached the leaf, for an arbitrary shared continuation answer.
  The leaf starts 15–22 bytes from the argument and needs 256 readable
  bytes. The shared unmodified suffix is checked independently over all
  256 bytes, replacing literal comparisons by their separately discharged
  specification. The only arm difference in the suffix is a loop pragma.
* **Scope.** The front job distinguishes terminal outcomes 0 and 1 from
  tags at least 32. The tag uniquely records the positive suffix offset
  and all five Boolean flags, so agreement preserves the actual call
  boundary. The remaining body is identical for both arms and checked on
  arbitrary rule fields and bytes, including paths from every front route.
  The Python argument is fixed at byte 17 and needs at most 7 + 15 + 256
  bytes. The longest relative footprint is therefore 295. As in the
  quarantine check, all earlier bytes remain arbitrary. The independent
  continuation answer is valid for both values at that same pointer. A
  separate direct proof checks the private-state helper.

The reduction trusts the reviewed extraction of the pinned source, C11
models of the fixed-width copies, the CBMC toolchain and the bridge
arguments above. The driver maps the GCC memcpy spelling to CBMC's standard
library model. Inspect the [candidate notebook](../NOTEBOOK.md) for earlier
timeouts and model failures. They are not counted as successful jobs.

## Fresh controls and reproduction

[The additional controls](boundaries.c) were frozen in `176d62b1` after
candidate lock. Two pairs per target cover exact-end and embedded-NUL
comparisons, saturated home lengths, high UID and mode bits, quarantine
offsets, Python version and leaf scan limits, managed media priority and
browser versus native-messaging scopes. A separate sweep covers equality at
all 4,097 lengths and final-byte inequality at the 4,096 nonempty lengths.
Each arm passed 8,217 comparisons per execution, twice at `-O2` and twice
at `-O0` with undefined-behavior sanitization. All are host CPU tests.
They neither run synthetic paths nor replace the symbolic checks.

From the integrated repository, with the [pinned executable](../TOOLCHAIN.md)
in `CBMC`, choose four available CPUs and unused directories. The following
uses the measured affinity. Both commands are offline during measurement.

```sh
h2=research/hearthproof_v1/h2
for run in /tmp/h2-review-1 /tmp/h2-review-2
do
  taskset -c 4-7 python3 -IBS "$h2/run.py" --cbmc "$CBMC" --output "$run"
  python3 -IBS "$h2/run.py" --verify "$run"
done
python3 -IBS "$h2/review/audit.py" /tmp/h2-review-1 /tmp/h2-review-2 --output /tmp/h2-audit.json
```

## Independent disposition · 30 December 2026 UTC

**ACCEPT H2 and P-B for the specified bounded source-level obligations
and offline regressions.** The four-core measured wall times meet the
120-second limit, including the clean and seeded controls. The result is
conditional on the explicit immutable-map model, composition argument and
toolchain above. This decision neither grants H3–H7 nor certifies a live
kernel, deployed policy, arbitrary toolchain or adversarial submission service.

The reviewer independently read both full archives from candidate evidence
commit `9afd6fd30e3d692dd8cc06539697ea033be06b7c` and rechecked their raw
property packets. The host measured 43.160406 s, the guest 36.166196 s.
Both match the two reviewer runs. The [additional candidate receipt](../evidence/replays.json)
reports another host run at 31.192684 s with the same semantic digest. Its
raw archive was not part of the reviewed commit, so it is separate from
the four fully regraded runs.

The [regression record](../evidence/regression/regressions.json) binds two
different boot identifiers. Both ran as UID 1000 with loopback only, exited
successfully and preserved all 33 and 15 respective payload digests against
the pinned sources, tool and oracle. Host and both guest runs passed the
existing `test_gate` and `test_managed` executables plus all three P-B test
methods. All 12 desk test methods passed on the host. The guest solver ran on
the first boot. The reviewer verified the published guest evidence and did
not independently boot those guests. These CPU tests exercise ordinary C
source semantics without installing a BPF program or invoking a live LSM hook.

From an integrated checkout, the independent raw read can be repeated with

```sh
python3 -IBS "$h2/review/audit.py" "$h2/evidence/host" \
  "$h2/evidence/regression/solver" --output /tmp/h2-published-audit.json
```
