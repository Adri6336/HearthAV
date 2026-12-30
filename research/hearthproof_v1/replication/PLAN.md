# H5a replication plan

Frozen before calling either helper. The known discovery appears in the
[proposal](../../proposals/hearthproof_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md#h5-revision-and-proof-obligations).
It predicted 93 crossings out of 256 for the floored calculation. This is an
independent reimplementation of that **known** experiment, with zero held-out
cases. H5 remains revised. No H5b, H5c, host-day or endpoint claim follows.

## Inputs and scoring

Read the registration in [the C0 specification](../DEFENSE_METRICS_SPEC.md).
Use all 256 eight-bit masks in ascending order, highest bit first, with 0 and 1
mapped to 0 and 2. Each mask has mass 1/256. No random seed, fitting, resampling,
exempt plane or sequential trial enters this experiment. The bit positions
represent static, kernel, memory, network, deception, intent, immune and
integrity, in that order. The cap is inactive for 1 and 2.

Compute the six products by grouping the four edges incident to kernel and the
remaining two incident to network. If their sum is P, the integer numerator
is 4 + sum(inputs) + 8P + 140 product(inputs), divided by 200. Repeat with
zeros replaced by ones. The independent oracle reads no production constants.
The frozen digest covers every vector with both rational scores, and every
outcome of the controls. Use inclusive threshold 20 throughout.

* Require the exact floored mean 237571/12800 and 93 crossings. For each
  exponentiated Python helper output require finite absolute error at most
  1/10¹² against the rational, and an identical threshold decision. Reject
  discrepancies, even if totals agree.
* Require raw mean 1 and one crossing, 255 differing raw and floored scores,
  one crossing in the two equally likely perfectly shared raw inputs, and
  mean 3/2 in the four possible independent two-input maxima.
* Keep the existing 10,000-trial test (seed 20261227) intact. Its first draw
  stream counts floored helper crossings and the second asserts rates on
  fresh unfloored draws. Both differ from this finite experiment.

## Revisions and independent checks

Compare the historical pin and the post-refinement registration in
`freeze.json` using exact Git blob bytes, SHA-256 and separate interpreters.
Check helper bodies and review benign-role changes independently. Recompute
the fixture hashes before each run. The Rust supplement calls the full pinned
module, compiled directly with rustc, on log factors (including log zero as
negative infinity) and a fresh unkeyed same-time state. Record both as separate
columns under the same error and crossing checks. This is a bounded audit of
those calls. It makes no claim about general language parity or real telemetry.

Repeat each pin twice on the host, then replay in two separate networkless
KVM boots. In each boot use direct Python, Python under the guest-built
production Phase-2 Landlock and seccomp filter, and the host-built Rust
program. Preload before lockdown. Require success, positive status, a blocked
file open and parent-observed seccomp mode 2 with a new filter. This harness
uses the native Phase-2 entry point in a synthetic worker, without the
production broker or Phase-1 launcher. Rust runs directly. Require identical
binary64 scores across pins, repeats and Python modes within an environment.
Report host and guest separately because math libraries and summation can vary.

Archive vector outputs, per-column hashes, worst error and environment details.
A broken tool, missing result or changed pin blocks a replication. A numeric
failure requires review against the frozen criteria. Preserve both kinds of
failure without adjusting any threshold, attribution or denominator.
