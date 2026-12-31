# Independent Law 4 review of the final functional changes

**ACCEPT for the checks below.** I compared
`90e999cbe8f5a054ed3be4778b7c69343db4cc60` with
`f930ee890e415bba4515bedb4c6c2a143cd19fdd` on 31 December 2026 UTC.
I reviewed the frozen code independently and fixed the [source-informed
cases](cases.json) before running either revision.

- The candidate visited all 47 relevant AST nodes in the order of
  `ast.walk` with the same ancestor chains. Both revisions produced the
  expected 25 ordered references across eight examples, including nested
  imports, assignment order, same-line calls and loader expressions.
  Direct indexing, uncached indexing, cold cache and all 14 warm hits
  agreed. The serialized reference caches were identical.
- All 12 hand-scored functions matched the expected cyclomatic complexity,
  cognitive complexity and maximum nesting. Whole-file metrics agreed too.
- Both rescue formatters and the claim replacement function agreed on 80
  short strings, including ordinary prose, repeated phrases, punctuation,
  mixed case and framed claims. All 89 match spans agreed. Both formatters
  also matched the expected text at a 12-character limit.
- The earlier diagnostic caveat is resolved. Removing `gate.rs`, `wall.rs`
  or `defenses.rs` produced a returned error naming the absent path on
  both attempts per file. The prior revision raised `FileNotFoundError`.
  Restoring each file recovered the clean cached result.

The [script](review.py) stages Git blobs into separate temporary directories.
It parses fixture source as data. The actual contract checker ran on synthetic
specifications with compilation disabled. Scope excludes full repository
checks, guest tests and timing. The [receipt](results.json) records both
input inventories, shared results and per-revision diagnostics.

From the repository root with both commits available locally, set `review`
to this directory. Two runs reproduced the receipt byte for byte on Linux
with Python 3.10.12.

```sh
(cd "$review" && sha256sum -c SHA256SUMS)
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/results.json"
cmp "$out/results.json" "$review/results.json"
```
