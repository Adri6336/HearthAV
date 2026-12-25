# Review a rollout offline

[rollout.py](rollout.py) checks a candidate’s aggregate evidence against the
[security review and release checklist](../HearthAV/docs/guides/SECURITY.md#release-verification-checklist).
It has no collector, network client, publishing action or installation privileges.
A successful check means **ready for human review**. It cannot authenticate the input,
establish the truth of attestations or authorize expansion.

From the repository root, generate an empty form, fill in reviewed results locally
and evaluate it with Python 3.10 or newer.

```sh
python3 -IBS benchmarks/rollout.py --template > evidence.json
python3 -IBS benchmarks/rollout.py < evidence.json
python3 -IBS benchmarks/test_rollout.py -v
```

Keep the completed form out of source control. Supply only voluntary aggregate measures.
Never include identifiers, dates of individual activity, paths, addresses, file contents,
URLs, credentials or command lines. Avoid small group disclosures. The input is a single
UTF-8 JSON object up to 32 KiB. Unknown fields and duplicate keys are rejected. Counts
are nonnegative integers up to one trillion. Missing numbers are `null`, never inferred
as zero. The fixture in the test suite is entirely synthetic.

| Decision | Exit | Required response |
| --- | --- | --- |
| `halt` | 3 | Stop expansion. Preserve local evidence, arrange administrator recovery to the last trusted generation and publish a reviewed incident summary with no personal details. |
| `hold` | 2 | Resolve unmet thresholds, incomplete reviews or invalid evidence before proceeding. |
| `review` | 0 | Review the evidence and candidate manually. The tool takes no deployment action. |

Treat invalid input and tool failures as a hold. Escalate any known stop immediately,
even if the aggregate report is malformed or incomplete.

## Completing the form

* Set `opt_in_only` to true only after confirming consent for the reported aggregates.
  Choose `target` from `1%`, `5%`, `25%` and `all`. Supply every previously reviewed
  cohort in order, starting with `internal`. For example, review of a move to 5% requires
  `["internal", "1%"]`. The evaluator treats the move from 25% to all supported
  installations as broad rollout.
* Report each stop event count for this candidate across all cohorts and required probes.
  A lost recovery route, unauthorized access during a mandatory probe, material reporting
  regression or signed update failure immediately halts expansion. The evaluator also
  treats the audit’s zero-tolerance failures as stops, including lockout, irreversible
  containment, data loss, missed decisions, unexplained gaps, false healthy states and
  unreported event losses.
* Record the number of supported kernel and distribution combinations and the number
  tested. For each transition, enter the **lowest** completed cycle count among those
  combinations. Every combination needs 100 each of boot, crash, suspend and rollback.
  Report matched whole-system CPU overhead on real devices in basis points, rounded up.
  The limit is 170, equivalent to 1.7%.
* Set each `evidence` field to true only after its owner reviews the underlying records.
  Keep OS, device, workload, account, policy generation and definition age with local
  runs. Include the previous signed build where the feature exists. Review the audit’s
  full home and network matrix, separate packet and alert counts after grouping, dated
  independent detection holdouts and outcomes by class. Verify retry, bounded queues,
  degraded status and whole-device performance under load. No threshold is inferred for
  a metric the audit leaves to expert review.
* Count first-time participants including screen reader users. `unaided_both` counts
  those completing recovery **and** mistaken-block reversal unaided without a terminal.
  At least 95% must succeed and every failure needs review.
* For the same consenting pilot population, count elapsed days, distinct contributing
  devices and households, complete monitored device-days, missing device-days and
  mistaken automatic containment events. Do not count advisory alerts or missing days
  as observed exposure. Any missing days hold this assessment pending reconciliation.
  Each contributing device has at least one complete day. Broad rollout requires at
  least 30 days and 10,000 observed device-days.

## Uncertainty and households

For broad rollout the evaluator requires a one-sided 95% upper rate **strictly below
one mistake per 1,000 device-days**. It computes a reference limit assuming independent
Poisson events at a constant rate. The algorithm [inverts the lower tail](https://www.pp.rhul.ac.uk/~cowan/stat/trisep/cowan_trisep16_1.pdf#page=28)
at probability 0.05 and divides the resulting mean by observed exposure. With zero
mistakes the upper mean is `-log(0.05)`. At 10,000 device-days four mistakes yield an
upper rate of about 0.915 per 1,000, while five yield 1.051. Calculations support
up to one million mistakes. Values within floating-point tolerance of the limit hold.

Repeated devices and shared households can produce correlated mistakes. Household and
device totals alone cannot measure that dependence. Retain the underlying records
locally and obtain an independent analysis accounting for clustering, exposure,
the sampling plan and any repeated looks. Report its one-sided 95% upper rate as
`household_upper_95_per_million`, rounded up to an integer per **million** device-days.
This can remain null before the final stage. For broad rollout both bounds must clear
the threshold. A missing household analysis, a zero upper limit, a limit below the
observed rate or a value at least 1,000 per million holds expansion. Never substitute
the independent calculation for the household analysis.
