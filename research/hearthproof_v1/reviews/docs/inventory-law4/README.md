# Independent Law 4 review of shared source discovery

**ACCEPT for the behavior tested in ADR 0014.** I compared
`56085b3675fb73fa9a70339d38ff4d462c453e2f` with
`341baea93e7ba61e78e5afd62b03e93d4d65b911` on 31 December 2026 UTC.
I reviewed the frozen code independently and fixed the [source-informed
fixtures](cases.json) before running either revision.

## Findings

- Six phases covered initial fill, warm reuse, addition, move, a same-size
  import edit with restored modification time and removal. Each revision
  produced the same results with an enabled cache, disabled cache and no
  cache. The revisions agreed on the outputs and serialized cache bytes
  in every phase. The candidate reused all 57 entries from a baseline fill.
- The five source consumers shared one walk per enabled invocation, down
  from five. Disabled and uncached paths kept five walks. Markdown took
  its own walk, preserving duplicate links and its distinct exclusions.
  Separate roots remained independent. A new instance saw renamed files.
- The checks retained explicit and nearest-folder ownership, entrypoint
  validation, test roles, C assertion and shell filters, user unit identity,
  policy actions and research references. Service links followed complete
  absolute arguments, including pre-start commands, once per matching unit
  in input order.
- The candidate returned all 27 original bytes and the correct SHA-256
  when regular reads were limited to 1, 4 or 7 bytes each. The previous
  reader returned only the first chunk. Both bounded readers honored a
  smaller byte cap. Both revisions rejected directory, final symlink
  and FIFO inputs in the source and cache readers. The candidate requested
  nonblocking opens and needed no FIFO peer. The baseline had an idle
  local peer to keep the check bounded.

**Existing retention caveat.** The first baseline run found a moved service's
old `unit:` key still cached. I retained the original fixtures and recorded
inactive keys separately from active outputs. Both revisions retained one
old unit key after the move and two after removal. Neither reported absent
units. Other checked cache prefixes pruned the old paths.

## Scope and reproduction

The [script](review.py) stages Git blobs into private temporary directories.
The [receipt](results.json) records both tool inventories, output and cache
digests, walk counts and reader checks. Input-type results apply to
`read_and_hash` and the cache loader. The exercise used synthetic data and
fresh cache instances, with no product execution, repository generation,
timings or concurrent edits.

From a Linux repository root with both commits available, set `review`
to this directory. Two final runs reproduced the receipt byte for byte on
Python 3.10.12.

```sh
(cd "$review" && sha256sum -c SHA256SUMS)
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/results.json"
cmp "$out/results.json" "$review/results.json"
```
