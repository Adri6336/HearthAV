# H2 · Bounded C policy equivalence

**Six bounded targets passed, with 22/22 seeded changes detected.** The
first four-core run took **43.160406 s** for all proofs, controls, seeded
changes and trace processing. The [independent review](review/REPLAY.md)
and [guest replay](evidence/regression/solver/results.json) agree on all
31,838 property outcomes. Every recorded offline regression below passed.
The [H2 register](../../proposals/hearthproof_v1/hypotheses.json) also
requires project-level LSM regression evidence. [Four supplementary boots](kernel/README.md)
passed the enforcement and unavailable-hook controls. [Eight Lean
lemmas](bridge/README.md) check how the local contracts compose under the
stated premises. The kernel and Lean runs have separate budgets.

This is a research result for the pinned C11 source under an immutable
unified policy. The complete argument combines ten CBMC checks with reviewed
induction and composition steps. It makes no claim about kernel loading,
concurrent policy updates, machine code, verification by the Linux eBPF
verifier, path resolution on a live filesystem or deployment effectiveness.
The solver and CPU tests never install a loader or attach a hook. The
supplementary kernel trials use disposable guests only.

## Reproduce

Start at the repository root. Python 3.10+ can check both archived runs
offline without CBMC, KVM or third-party Python packages.

```sh
h2=research/hearthproof_v1/h2
python3 -IBS "$h2/test_h2.py" -v
python3 -IBS "$h2/test_reports.py" -v
python3 -IBS "$h2/test_regressions.py" -v
python3 -IBS "$h2/run.py" --verify "$h2/evidence/host"
python3 -IBS "$h2/run.py" --verify "$h2/evidence/regression/solver"
```

For a new experiment use [the pinned checker](TOOLCHAIN.md), Linux x86-64,
GCC, and at least four available logical CPUs. The default worker count
and affinity limit are both four. Every output directory must be new.

```sh
out=$(mktemp -d)
python3 -IBS "$h2/run.py" --cbmc "$CBMC" --output "$out/host"
python3 -IBS "$h2/run.py" --verify "$out/host"
```

The optional two-boot replay requires the project's
[VM runner](../../../HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py),
ordinary-account access to Docker and hardware KVM, the local image digest
in [regressions.py](regressions.py), and the normal host desktop-launcher
test dependencies. Image building is disabled. Guest payloads are limited
to the required test and model sources, plus the checked tool on boot one.

```sh
python3 -IBS "$h2/regressions.py" --cbmc "$CBMC" --output "$out/regression"
python3 -IBS "$h2/run.py" --verify "$out/regression/solver"
python3 -IBS "$h2/run.py" --cbmc "$CBMC" --output "$out/repeat"
python3 -IBS "$h2/review/audit.py" "$out/host" "$out/regression/solver" \
    "$out/repeat" --output "$out/replays.json"
```

The [reviewer's audit](review/audit.py) independently reads the original
checker JSON and reruns [fresh CPU controls](review/boundaries.c). It
requires the Git object for the frozen driver. A repeat can differ in ZIP
timestamps, temporary paths and timings. Compare `semantic_sha256` and
`traces.json` digests in [the receipts](evidence/replays.json). File hashes
and regrading check consistency, without authenticating the machine or
proving the reported times.

## Scope and proof obligations

The [production policy](../../../HearthAV/confinement/lsm/policy.h) and
[layout](../../../HearthAV/confinement/lsm/gate.h) match both the original
proposal `41751896` and the working baseline `46fcaa8e` byte for byte. The
[reviewer contract](review/README.md) was locked at `93917e52` before the
driver freeze at `4cd80b13`. [pins.py](pins.py) enforces source digests.
[model.py](model.py) generates isolated translation units. It includes
each arm under its own symbol names and selects `__bpf__` for one arm.
The [ABI prelude](proofs/abi.h) fixes little-endian Linux LP64, 8-bit
bytes, the unified layout, and checked C `memcpy` in place of the GCC
intrinsic. Each job uses a new temporary directory.

An input path has 4,096 readable bytes, including arbitrary zeros and bytes
after them. Policy contents are arbitrary and stable across a volatile
reload. The home field has 128 bytes. All lengths, mode bits, UID, core
and inode values span their unsigned widths except the explicit comparison
limit of 4,096. Execute, write and read are independent booleans. No
assumption requires well-formed names, enrollment or NUL termination.

| Target | CBMC units | Contract |
| --- | --- | --- |
| `hearth_streq` | [literal](proofs/literal.c), [step](proofs/step.c) | Byte equality through every length 0–4,096, including embedded zeros |
| `home_prefix_match` | [home](proofs/home.c) | Compare exactly min(length, 128) bytes |
| `unsafe_managed_image` | [image](proofs/image.c) | Eligibility needs a root-owned regular file, no group or other write bit, and no writer |
| `is_quarantine_path` | [quarantine](proofs/quarantine.c) | Require home length 1–127, matching home bytes and the exact directory prefix including the final slash |
| `is_python_site_persist` | [version](proofs/version.c), [leaf](proofs/leaf.c) | Version alphabet and separator, exact customization names, .pth suffix, first slash or NUL and 256-byte saturation |
| `classify_access` | [front](proofs/front.c), [relative](proofs/relative.c), [secret](proofs/secret.c) | Exact resource scope and precedence, including managed media, temporary execution, home gating, browser and native messaging |

[run.SCOPE](run.py) includes supporting dependencies in each target score.
The private-state helper has a direct check in addition to its use inside
the classifier. It contributes no extra target.

### How the units compose

**Comparison.** `literal` checks both complete bodies with arbitrary arrays
and all lengths through 64 bytes. The widest comparison literal is 49 bytes
including NUL. For longer buffers `step` uses two full arrays and an
arbitrary word boundary *i* ≤ *n* ≤ 4,096. The induction invariant says
that the accumulated difference is zero exactly when the prefix agrees.
Initially the prefix is empty and the production accumulator is zero.
The extracted word step takes any incoming 64-bit difference after the
initial cut. Its zero test agrees with prior equality AND equality of the
next eight bytes. The index advances by eight, stays in bounds, and the
remaining whole-word count decreases. With fewer than eight bytes left the
actual 4/2/1 tail is checked for every residual length, including zero.
There are at most 512 full steps. The host loop returns on a mismatch and
otherwise advances by one, so adjoining each checked slice preserves the
same invariant. This last induction over slices and the binding of the
extracted step to the source are human-reviewed arguments.

**Readable prefixes.** Some jobs use the smallest convenient arbitrary byte
array covering every reachable read. Quarantine needs 127 + 33 = 160 bytes,
private state fits in 32, and the longest relative classification path uses
17 + 7 + 15 + 256 = 295. All reads and pointer operations remain checked
on the reduced objects. Every longer allowed buffer restricts to one such
prefix. These bodies neither observe object size nor use omitted bytes.
Extending a prefix therefore preserves its result. No trailing fixed zero
or other padding is assumed in these symbolic checks.

**Python.** The prefix reaches the leaf after 0–7 allowed version bytes and
`/site-packages/`. For both possible leaf results the two arms and the
oracle must agree on the return value, whether they reached a leaf, and its
exact address. Every reached leaf has 256 readable bytes starting at offset
15–22. The separate check takes all 256 bytes arbitrary. It uses the common
suffix after removing only a loop pragma and replaces literal comparisons
with the already checked byte contract.

**Classifier.** Terminal outcomes 0 and 1 are distinct from the continuation
tag encoding the relative pointer offset and five flags. Equality of tags
preserves the suffix address, core, managed-reader status and all three
access bits. The shared remainder is checked for arbitrary rule fields and
suffixes. At a Python call both sides use the same arbitrary Boolean result
and must pass the relative pointer plus 17 with 278 readable bytes. Since
the Python contract holds at that pointer for every continuation, substituting
the actual return value preserves all input correlations. No branch
probability or independence assumption enters these arguments.

### Unwinding and safety

Global `--unwind` ceilings are shown below. Overrides apply only to the
host and word loops of `hearth_streq`. The last column indicates forced
array theory via `--arrays-uf-always`. All jobs retain unwind assertions.

| Unit | Global | Host / word override | Forced |
| --- | ---: | --- | --- |
| literal | 65 | 65 / 9 | no |
| step | 9 | — | yes |
| home | 129 | — | yes |
| image | 1 | — | no |
| quarantine | 129 | 34 / 5 | no |
| version | 17 | 17 / 3 | yes |
| leaf | 257 | — | no |
| front | 129 | 17 / 3 | yes |
| relative | 65 | — | no |
| secret | 33 | 33 / 5 | no |

P-B clean and seeded jobs use 257 for Python and classification, 1 for
image eligibility and 129 otherwise. Comparator overrides are 65 / 9 in
jobs using that helper. The [per-job commands](evidence/host/results.json)
record the complete safety settings, including bounds, pointer primitives,
pointer arithmetic, signed and unsigned overflow, enum range, shifts and
division. These are CBMC's C model and enabled checks. The argument trusts
preprocessing, CBMC's lowering and library model, the SAT solver, reviewed
source cuts and the independent oracle.

## Evidence and grading

| Offline run | Proof s | P-B including controls s | Wall s |
| --- | ---: | ---: | ---: |
| [Host](evidence/host/results.json) | 28.945939 | 14.145175 | 43.160406 |
| [KVM boot one](evidence/regression/solver/results.json) | 25.019105 | 11.091734 | 36.166196 |
| [Host repeat](evidence/replays.json) | 22.786634 | 8.351640 | 31.192684 |
| [Reviewer one](review/replay.json) | 28.936855 | 13.347089 | 42.356146 |
| [Reviewer two](review/replay.json) | 27.514115 | 12.324391 | 39.897039 |

The 120 s threshold applies to the combined uncached run. The wall timer
includes pin checks, model generation, checker execution, grading, raw
archiving, trace extraction and output hashing. It stops before serializing
the final summary. Tool acquisition, boot time, separate regression tests
and later independent audits lie outside it. Each checker has a 150 s
infrastructure watchdog. Over-budget jobs cannot earn a pass.

[The inventory](properties.json) fixes the count and digest of every
property ID and description per job. [The grader](judge.py) requires a
definite status for all of them. The ten proofs had 4,356 successes.
The 22 pristine controls had 13,815 successes. The 22 seeded jobs had
13,630 successes and exactly 37 expected witness failures. No unexpected
assertion, unwind or library failure counts as detection.

The [P-B changes](mutations.py) implement only the
[frozen synthetic C0 cases](../redteam/pb/cases.json), in temporary
CBMC-only translation units. The [trace index](evidence/host/traces.json)
orders values as host witness, BPF witness, host twin, BPF twin. Each
designated arm must produce its exact alternate result in a concrete trace,
with the other outputs unchanged. All 44 seeded twin checks passed.
The 37 observations cover seven single-arm and fifteen dual-arm cases.
They supply 22 cases, with no statistical inference about deployment.

Each complete archive holds 54 raw JSON reports in `cbmc.zip`. For example,
`unzip -p "$h2/evidence/host/cbmc.zip" PB-01.json` shows one counterexample.
The primary host and guest archives are preserved. The additional repeats
have digest receipts. See [the notebook](NOTEBOOK.md) for pilot failures,
the deliberately insufficient unwind control and the freeze history.

[Regression records](evidence/regression/regressions.json) cover
`test_gate.c`, `test_managed.c` and the pristine P-B CPU checks on the host
and two distinct fresh guest boots. Only the host ran all 12 `test_desk.py`
tests. Both guests used UID 1000, loopback only, 4 vCPUs and 4,096 MiB.
The C tests simulate kernel helpers and the selected BPF arm runs on the
CPU. These tests establish the offline comparison only.
