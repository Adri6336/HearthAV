# Law 5 independent inventory check · 2026-12-31 UTC

**Pass on this sample.** Both `56085b3675fb73fa9a70339d38ff4d462c453e2f` and
`341baea93e7ba61e78e5afd62b03e93d4d65b911` met every frozen expectation.
All six paired output hashes matched across revisions and cache modes.

I used the prior revision’s interfaces to label [inputs.json](inputs.json)
before inspecting the change or running either version. Its SHA-256 is
`22dbe2640a5afad3a66aea2a8a1383c79388589baba32a35f323bd8f2c7a5cf7`.
None of the 16 distinct input file bodies matched a whole string constant
in either version of `test_arch_fitness.py` or `test_doc_graph.py`.
That comparison cannot exclude partial or dynamically assembled overlap.

- Four parsed units and three shipments produced four direct links in the
  expected order. Repeated command arguments and pre-start matches gave one
  link per unit. Relative paths, longer tokens and option values gave none.
  Two equally named services retained distinct link targets.
- The graph contained 7, 7, 9, 9, 9 and 7 sources across initial discovery,
  repeat, addition, ownership transfer, move and removal. Imports and test
  associations tracked the changes. Direct module and entrypoint ownership
  overrode directory defaults. Nested directories used the nearest owner.
  Duplicate and omitted assignments produced all four expected diagnostics.
- Each step reopened the persisted cache. All five subsequent steps had hits.
  Each cached result matched fresh discovery, and each source graph matched
  the standalone index. The final state reproduced the initial digest.

Run `python3 -IBS research/hearthproof_v1/reviews/docs/inventory-law5/replay.py --verify`
from the root of a Git checkout containing both commits. The replay uses disposable exports,
checks [results.json](results.json) and never runs the sample files.
State hashes cover the graph, module and test data, statistics, research
boundary output, parsed units, classification and rendered subsystem map.

This small synthetic review assumes stable files during each check and fresh
cache instances between checks. It tests service parsing and links directly.
It omits full trust discovery, native metrics, special files, concurrent
edits, full documentation generation and performance measurements.
