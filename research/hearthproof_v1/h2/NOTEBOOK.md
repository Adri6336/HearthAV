# H2 experiment notebook

## 30 December 2026 UTC · preregistered target and pilot work

Preserve the [original H2](../../proposals/hearthproof_v1/hypotheses.json)
and the independent specification. Require all six claims in the full
registered domain, complete safety and unwind checks, 22/22 seeded P-B
changes detected with attributable CBMC traces, correct controls, zero
host and guest LSM regressions, and completion within 120 seconds on four
CPU cores. Keep a separate record of proof, mutation and joint wall time.
These are research checks on immutable in-memory values.

* The first symbolic comparison stopped on a checker integration error.
  CBMC reported no body for the GCC intrinsic `__builtin_memcpy`. Its
  unconstrained result could also fail parity. Discard both findings as
  model failures. Route the three fixed-width copies through CBMC's
  standard C `memcpy` model. Keep library assertions enabled.
* A 128-byte direct comparison succeeded in 15.89 s. Separate host and
  BPF loop bounds reduced this to 2.19 s. A direct 512-byte and a
  4,096-byte comparison both exhausted 95 s pilot budgets. These
  timeouts supply no correctness information. Try an induction
  decomposition over the pinned byte and word loops, plus direct checks
  through the longest literal used by the policy.
* Direct dual-arm parity pilots passed for home, quarantine and Python
  site persistence. These first runs did not yet compare against the
  reviewer's independent specification and earn no endpoint credit.

## Composition pilots

* Direct comparison of all Python parsing and oracle loops in one unit ran
  past 100 s. Full classification ran past 75 s. Both were exploratory
  runs, not completed discharges. Preserve the original quantifiers by
  checking routing observations and each continuation independently.
* The first prefix harness returned offset 15 and compared it with 1.
  The specification uses logical AND, which normalizes its result to a
  boolean. That harness was wrong. Record the leaf pointer separately and
  compare return values for both possible leaf decisions. The revised
  prefix check succeeded without changing the policy or the specification.
* The full-array quarantine pilot with forced array theory hit a CBMC
  internal unsupported member expression. Default flattening took longer
  than the 60 s pilot. Model a 160-byte unconstrained footprint with all
  pointer checks enabled. This permits every input prefix and detects any
  read that could depend on later bytes. The relative classifier uses the
  same technique at 295 bytes.
* The first nine proof units completed in 28.893 s together on four CPU
  cores. Added a tenth direct check for the private-state helper called
  inside the classifier. This additional check is not a seventh target.

## Driver freeze and controls

* The production policy and layout match both `41751896` and `46fcaa8e`.
  The reviewer's independent specification was frozen at `93917e52`.
  Tool and source pins landed in `6d783e11`. Proof extraction and the
  ten units landed in `03227a34`, followed by the P-B controls and
  single-site CBMC-only changes in `2c23a32b`.
* Four home-only jobs initially produced checker warnings for comparator
  loop overrides that could never apply. Removed those overrides for
  home-only jobs. A calibration run fixed the expected property inventory
  by ID and description. Its statuses are excluded from the lock. A
  38.046403 s preflight preceded the final consistency checks on elapsed
  times, checker warnings and terminal statuses. Neither pilot supplies a
  measured result. The candidate driver was frozen in `4cd80b13`.
* Running the frozen literal unit with only `--unwind 1` in a separate
  diagnostic produced checker exit 10, 339 successes and failed unwind
  checks on `host_hearth_streq.0`, `bpf_hearth_streq.0` and
  `spec_compare.0`. The named equality assertion alone succeeded.
  The grade was INCONCLUSIVE, as required. This diagnostic did not add
  a P-B case. [Grading tests](test_reports.py) also cover malformed
  traces, missing properties and incorrect failure attribution.

## Measured evidence · 30 December 2026 UTC

1. At 13:39:45 the four-worker host run started on CPUs 0–3. It took
   43.160406 s. All 54 jobs met their own criteria and all expected
   differences were attributed to the designated seeded changes.
   [Host raw evidence](evidence/host/results.json) landed in `ba5e06f6`.
2. A first attempt at the existing desktop launcher suite under the
   development sandbox failed in setup because the sandbox obscured the
   ownership of system Python files. Preserved the original check and ran
   as the ordinary host user in the normal environment. All 12 tests
   passed, including a repeat during the two-boot experiment.
3. The first fresh guest started its solver at 13:44:09. CBMC completed
   in 36.166196 s. The runner reported 53.388 s including guest work and
   boot. A second fresh boot repeated the two C programs and the original
   P-B suite in 16.371 s including boot. Both had distinct boot ID hashes,
   Landlock ABI 4, UID 1000 and only loopback. No live policy was changed.
4. At 13:45:39 a fresh host repeat took 31.192684 s. The independent
   grader at `da8f68da` confirmed identical semantic digests for both host
   runs and the guest. [Receipts](evidence/replays.json), both boot logs
   and the first guest's full checker output landed in `9afd6fd3`. Two
   [independent replays](review/REPLAY.md) agree. Timing differences are
   preserved without selecting a fastest run for the primary endpoint.

The six bounded C contracts and frozen P-B suite met the numerical
solver gate. The accepted interpretation includes a manual composition
argument, described in [README.md](README.md). Kernel verification,
service startup and enforcement have distinct evidence requirements.
