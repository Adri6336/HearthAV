# Independent Law 4 review of the clipboard change

**ACCEPT for behavioral equivalence on these 43 inert cases.** I compared
`f930ee890e415bba4515bedb4c6c2a143cd19fdd` with
`4201d1f56537e45b7e04c76ade87e00f8cad7ef2` on 31 December 2026 UTC.
I reviewed the frozen change independently and fixed the [source-informed
examples](cases.json) before execution. Only `hearthshell_gate.py` changed
among the six Python inputs.

The two revisions agreed on every complete decision, normalized text and
notes, selected text and extraction status. The boolean predicate agreed
with each decision. The [receipt](results.json) retains both source
inventories, separate output digests and the shared observations.

- All 19 hand-derived examples matched their expected results, including
  13 command selections and six document or prose rejections. These cover
  repeated and alternating lines, path and operator joins, indentation,
  prompt stripping, YAML checks and both Markdown fence families.
- All 15 Unicode examples matched their expected results at five character
  offsets across three chunks. The ten format-character cases produced
  spoof decisions with the expected cleaned text. The five ordinary text
  controls retained their original characters.
- The lexer matched 134 expected token spans across eight selected texts
  and both views of the Unicode cases. Spans record kind, zero-based start,
  exclusive end in characters and one-based line. The parse tree digests
  agreed for every checked view.

**Existing discrepancy.** The line-local fetch helper agreed with eight of
nine hand labels. Case 4 returned false on both revisions where I expected
true. Both full decisions classified the sample as Bash and selected the
expected second line. I kept the original label. After the initial assertion
stopped on this case, I changed the [replay](review.py) to record helper
disagreements separately from revision equality. Inspect
`shared.fetch_label_disagreements` when replaying.

## Reproduction

The replay uses temporary Git exports and separate Python processes.
No input text ran. It used no real clipboard, network, system services or
timings. This sample cannot establish universal equivalence or latency.
Both final runs were byte-identical on Linux with Python 3.10.12. From
the repository root with both commits available, set `review` to this
directory.

```sh
(cd "$review" && sha256sum -c SHA256SUMS)
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/results.json"
cmp "$out/results.json" "$review/results.json"
```
