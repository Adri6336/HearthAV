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
