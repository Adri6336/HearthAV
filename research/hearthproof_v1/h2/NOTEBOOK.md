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
