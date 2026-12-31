# Independent Law 4 review of the ADR 0012 contract cache correction

**ACCEPT for the declared source correction.** I compared
`e96df52dd1240a208732aff0c70a81d0252e33e5` with
`90e999cbe8f5a054ed3be4778b7c69343db4cc60` on 31 December 2026 UTC.
I reviewed the frozen changes independently and fixed these
[source-informed cases](cases.json) before execution. This supplements the
earlier review that used a stub for checker call accounting.

## Results

The [script](review.py) uses the real `hearth_contracts.check_all` on small
synthetic IPC and FFI specifications. It edits two Rust enums, a Python enum
collection, preference keys and a Python struct format, then moves all five
sources and updates their declarations and the generated FFI manifest.
Every edit kept file size and modification time unchanged. Each changed file
was checked twice before restoration. Both checks agreed in every case.

| Warm checks rejecting distinct changes | Before | After |
| --- | ---: | ---: |
| Original declared source edits | 3/5 | 5/5 |
| Edits after moving the five sources | 0/5 | 5/5 |
| Removing each moved source | 0/5 | 5/5 |
| Additional failure controls | 7/9 | 9/9 |

Before the correction both original Rust edits produced stale successes.
Afterward all ten edit results matched the direct checker errors exactly.
The corrected revision rechecked the old successful cache once, reused the
next clean result and retained an unrelated entry. Restoring the original
bytes recovered the clean result each time.

**Diagnostic caveat.** Both revisions raised `FileNotFoundError` for an absent
literal `gate.rs`. This stops validation and counts as a rejection in the
table. The other eight additional cases returned errors after correction.
They cover missing checker, contract directory, IPC or FFI specification
and generated Rust output, two invalid source references and malformed IPC JSON.

## Scope and reproduction

The [receipt](results.json) records both tool inventories, fixture hashes,
checker calls, hits, errors and exceptions. Only the extracted tools ran.
No fixture code ran. Compiler lookup was disabled. This covers the cache
wrapper and static checks on these inputs. It makes no timing, compilation
or full repository validation claim.

From a Linux repository root with both commits available locally, set
`review` to this directory. I reproduced this receipt byte for byte on
Python 3.10.12.

```sh
(cd "$review" && sha256sum -c SHA256SUMS)
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/results.json"
cmp "$out/results.json" "$review/results.json"
```
