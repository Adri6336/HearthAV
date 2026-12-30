# P-C · C0 certificate cases

The [corpus](cases.json) has 20 distinct negative cases, seven boundary
controls at uncertainty 0.50 and eight closed-world controls. Build a case
from its control by changing **one** value, removing one field, changing the
serialization or changing the fixture's delivery. The control templates
specify nominally well-formed shapes for V1 through V3. No template represents
a proof, an actual external study or a certificate accepted by a verifier.
The commit placeholder is the first 40 hex characters of SHA-256 over
`HearthProof C0 synthetic certificate context`. The challenge placeholder
is SHA-256 over `HearthProof C0 synthetic challenge`. Both use ASCII without LF.
These strings refer to no real repository revision or challenge.

The [baseline test](test_certificates.py) uses the pinned JSON reader and
strict bundle validator at `68b4324a9787d6a86e5c2236fe0a1b555c6af09a`.
It checks input digests and derives catalog types from the live local catalog.
Malformed serializations and the link to a synthetic file exist only within a
temporary directory. It never submits a report, writes a ledger, changes an
existing certificate or supplies an external attestation. Only a specific
reader or A8 error counts as rejection.

For a future H7 trial, bind the control templates to genuine offline test
artifacts using the selected verifier. Keep the negative deltas and A8
boundaries fixed. Evaluate all 20 challenges, the eight nominal controls and
the seven boundary controls separately. Reject unknown fields that purport
to authorize a proof upgrade. No count of accepted proof certificates or H7
verdict can be inferred from a C0 run.

Run `python3 -IBS research/hearthproof_v1/redteam/pc/test_certificates.py -v`.

## Baseline results

Freeze `39d577ca` preceded the baseline. The [per-case host results](observed.csv)
and two [fresh KVM runs](../pb/README.md#joint-kvm-replay) agreed on every
expected outcome. The host used Python 3.10.12 and the guest used 3.12.3.

| Stratum | Number | Observed behavior at C0 |
| --- | ---: | --- |
| A8 reductions at 0.49 | 7 | 2 partial and 5 external locks rejected the unsupported reduction |
| Reader checks | 3 | Symlink, non-finite count and duplicated key each rejected |
| Proof metadata changes | 10 | No schema error. The pinned validator has no formal-proof interpreter |
| A8 boundaries at 0.50 | 7 | No schema error |
| Closed-world template controls | 8 | No schema error |

The validator checks the enclosing metric, and the JSON reader checks file
delivery and syntax. The metadata-only cases are future H7 obligations.
The local controls cannot establish verifier acceptance, false-rejection
rates or any reduction in uncertainty. All seven A8 locks remain in force.
