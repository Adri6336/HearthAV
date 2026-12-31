# Law 4 review of the optional package inventory

**Accept for staged file preservation and installer verification.** On
31 December 2026 UTC I independently checked
`71fc4e45e758499505bcd88535f0d87059df44be` against
`98822095612d5ed297bbb0d1c6c049d59547758b` using local Git objects.

| Edition | Payload files including integrity manifest | Checked caches |
| --- | ---: | ---: |
| Ordinary | 189 → 189 | 0 → 0 |
| Execution only | 191 → 191 | 0 → 0 |
| Site | 259 → 215 | 66 → 22 |
| Session | 258 → 214 | 66 → 22 |
| LSM | 259 → 215 | 66 → 22 |

Only the 44 shell caches disappeared in each affected edition. Every
source remained authenticated. Among shared payload files only `guard.py`
and `integrity.json` changed bytes. I checked all 264 cache headers against
their sources. All 14 scanner and eight immune caches per affected edition
matched byte for byte. The five shipping maps, 37 worker preloads, links,
executable lists and dependency bounds were unchanged. Both revisions
rejected the 11 other selector combinations.

The [replay](review.py) stages the actual `package.files()` output and
checks each tree with its own guard. It calls the candidate
`installer.activate()` with recorded payload bytes and redirects the real
guard to the fixture tree and current uid. All 10 clean or restored checks
reached the intercepted transition request. All 29 negative controls stopped
earlier. In each affected edition the guard rejected both an old, valid
lexer cache and all 44 old shell caches together. See [results](results.json).

Optional native executables and the site extension use inert copies of the
tracked engine for layout only. No installation, administrative commands,
worker runs, native policy tests or compressed package measurements occurred.

Replay as a regular user on Linux x86-64 with CPython 3.10.12. From the
repository root set `review` to this directory. Selector bits represent the
execution gate, site extension, session and LSM in that order.

```sh
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/results.json"
cmp "$review/results.json" "$out/results.json"
```
