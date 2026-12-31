# Independent Law 4 review of ADR 0012

**ACCEPT for the documentation checks tested here.** I compared
`28cd3782734f23e70e15eb3b89225361bce961e1` with
`e96df52dd1240a208732aff0c70a81d0252e33e5` on 31 December 2026 UTC.
I reviewed the frozen sources without implementing the change. I fixed the
[source-informed cases](cases.json) before running either revision. Both
produced identical validation results and cache contents for the graph
fixtures. I found no weakening of the checks in this scope.

## Findings

- In 13 graph states, the cached and uncached indexes agreed with each
  other and the expected import targets. All six orders of three editions
  resolved correctly, including a third importer with the opposite order.
  Moving staged peers, adding a local peer and removing it changed references
  as expected. Editing a single import without changing its file size or
  modification time caused one miss. The candidate reused all nine entries
  from a baseline cache.
- Across seven Markdown states, both revisions reported 4, 4, 5, 0, 3, 6
  and 2 broken links in sequence. Each reported occurrence matched its
  source directory and target in order. Moving, restoring and removing
  targets changed the result even with four document cache hits. An edit
  preserving size and modification time invalidated just that document.
- Across 13 contract checks the candidate attempted nine checker imports
  against 13 before. Both ran the checker nine times. Header bytes, checker
  bytes and compiler availability affected reuse. Two consecutive failures
  remained visible until success.
- All 18 validation controls agreed. They covered file and cache symlinks,
  decoding, inventory and cache errors, pruning, duplicate destinations,
  missing editions, the deferred import exception, dependency isolation
  and relative ABI links across output directories.

## Scope and reproduction

The [script](review.py) stages Git blobs in temporary directories and uses a
separate Python process per revision. Each state reloads its own cache object.
Synthetic sources are parsed as data. The contract checker and compiler lookup
are stubbed to measure call behavior. Full generation, contract compilation
and timing require separate evidence. The [receipt](results.json) includes
source hashes, both result digests, the shared observations and separate
import traces.

From the repository root with both commits available locally, set `review`
to this directory. I reproduced the receipt byte for byte on Linux with
Python 3.10.12.

```sh
(cd "$review" && sha256sum -c SHA256SUMS)
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/results.json"
cmp "$out/results.json" "$review/results.json"
```
