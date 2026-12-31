# Historical comparisons for HearthProof and Unified Threat Detection

Registered 31 December 2026 UTC, before the parser change. This is a joint
supplement to the [HearthProof](../DEFENSE_METRICS_SPEC.md) and
[Unified](../../unified_threat_detection_v1/DEFENSE_METRICS_SPEC.md)
registrations. We already saw a scanner regression and variable AM-23 times
in exploratory runs. Replaying published decisions is retrospective.

## What to compare

For every accepted **or rejected** card, bind the comparison to its full
evidence commit and the frozen pre-change revision. Require it when
publishing the decision and when verifying the joint archive. Share one
pair across cards with identical endpoints. Preserve the original evidence,
including negative results. A source audit cannot decide a theorem, turn a
public fixture into an unseen case or establish a deployment claim.

| Scope | Frozen source | Evidence commit |
| --- | --- | --- |
| H5a replication | programme baseline `68b4324a` | `e9a1c8d0` |
| H1 gate | programme baseline `68b4324a` | `683e7873` |
| H2, H8 and H9 | registered C1 base `46fcaa8e` | `12a4d50f` |
| Parser follow-up | integrated pre-change `b68164fa` | committed implementation |
| Cumulative follow-up | programme baseline `68b4324a` | same implementation |

H1 preceded the joint C1 work. H5a changed no product files. Preserve
that comparison as a check on repeatability. C1 includes the scanner
repair as well as research. Separate the follow-up against the immediate
parent product from the cumulative comparison. Freeze the base of each
new phase in both the applicable study record and Git *before* changing
the product. Record an additional pair for a different immediate base.

## Measurement contract

* Use reviewed, committed ancestors only. Export each complete HearthAV
  tree to fresh scratch storage. Rebuild the native helpers. Bind commit,
  product tree, runtime, generated graph, shipping manifest, audit source,
  catalogue, scanner test and native identities. Use one Linux host, Python
  and compiler per pair. Reject changes in the measurement instruments or
  workload until a new protocol can measure both sides consistently.
* Run a full static S0 and the original RV-A-05 scanner test separately on
  each side. Keep assertion failures distinct from test infrastructure
  errors. Run six **full** S1 pairs in AB, BA, AB, BA, AB, BA order with
  fresh processes and private homes, 1,000 Monte Carlo trials, 300 tail
  samples and no diff filter, live ledger, external results or holdouts.
  Do not pool S0 with the overlapping S1 measures.
* Retain each run, including vetoes. Require the same seven S0 and 31 S1
  metric identifiers, the full catalogue and valid schema. Report both
  scopes, all missing endpoints, per-metric values, target and veto
  outcomes, and paired differences. Use medians for descriptive timing.
  Never average away a veto. Flag any candidate veto, failed scanner
  control or lost target for review. Report unchanged target misses too.
  Refuse incomplete evidence. Successful archive verification confirms
  faithful accounting even when a recorded measurement failed.
* Keep every workload-specific proof, scanner, policy and adapter control
  in the original regrade. Store no clipboard, user or field data.

## Parser follow-up

AM-23 is the maximum elapsed time across the five existing HearthAudit
cases. Preserve the complete input, watchdog, **100 ms target** and
**250 ms veto**. Separately record 12 alternating pairs of per-case
gate, parse and display timings, without pooling those instrumented
times into S1. Compare the complete parser and gate outputs with the
pre-change implementation on the five cases and fixed generated controls
covering literal spans, operators, quoting, substitutions, brace syntax,
Unicode, malformed inputs and budget boundaries. Require zero discrepancies.
Keep per-case stage measurements separate from profiler diagnostics.

This measures one host and a small public suite. It cannot satisfy the
catalogue's broader guidance for 299 distinct pathological inputs or
estimate field rates. Treat quantitative changes as observations on
these paired revisions. Do not infer causality from a threshold crossing.
