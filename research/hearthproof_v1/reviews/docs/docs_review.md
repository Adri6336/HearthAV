# Law 5 review of ADR 0012

**Pass for the independent functional controls.** Baseline
`28cd3782734f23e70e15eb3b89225361bce961e1` and candidate
`e96df52dd1240a208732aff0c70a81d0252e33e5` returned identical
[results](docs_results.json). The combined output SHA-256 was
`03b4e25d704fef1837269a7db04ee7525736b41ad1e009a4cec8886ac70656d2`.

* Each Markdown pass checked nine occurrences. After moving the target,
  all three broken links shifted to the other chapter, including a duplicate
  and a relative alias. All three document lookups hit the persisted cache.
* Six ABI source links retained their order and line anchors at two
  directory depths. Returning to the first output directory reproduced
  the complete ledger byte for byte.
* Reversing one client's edition order changed only that client's sibling
  lookup. Editing a second import with the same byte length changed only
  the second lookup. Each step reused seven of eight entries. Adding a
  source refreshed all nine. The cached and uncached indexes agreed.
* Source discovery included the declared extensionless Python launcher
  and skipped the documentation, target and bytecode directories. Missing
  and undeclared entrypoints, shipment exceptions and transitive
  dependency errors behaved as expected. C, header and shell counts agreed.

I read the implementation before freezing the [fixture manifest](docs_controls.json)
with SHA-256 `138229a4ad28a4ee0c3070222a1b096a354baaf0c59c547f969e7512177053b5`.
I then opened developer tests and ran both revisions. None of 22 fixture
paths occurred verbatim in the candidate's twelve documentation test files.
This screen misses dynamically constructed names and shared concepts.

The [runner](docs_review.py) uses separate Git exports and temporary data
trees. Fixture source stays inert. The check covers synthetic paths and
rendered links only. It does not assess contract compilation, full
repository drift, or timing.

Run from the repository root with both commits available locally.

```sh
python3 -IBS research/hearthproof_v1/reviews/docs/docs_review.py --verify
```
