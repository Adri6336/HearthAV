# Law 5 package inventory review · 2026-12-31 UTC

**Pass on the frozen controls.** Compared
`71fc4e45e758499505bcd88535f0d87059df44be` with
`98822095612d5ed297bbb0d1c6c049d59547758b` under Linux CPython 3.10.12.
The [labels and fixed text](inputs.json) were frozen before receiving
the candidate at SHA-256
`1ce2d0dd7b96dfb96a7177d727c746bb432043bc91732d52399a80b14b9e49a6`.
The labels allowed different optional cache membership, with a complete
source roster and at least one authenticated cache in the CPython edition.

| Edition | Python sources including launcher, both | Prior caches | New caches |
| --- | ---: | ---: | ---: |
| Ordinary | 140 | 0 | 0 |
| Gate only | 140 | 0 | 0 |
| Gate with CPython policy | 140 | 66 | 22 |

The 44 removed cache entries exactly matched the baseline shell module list.
The CPython loader read the same fixed literal from `hearthshell_words.py`
via checked bytecode before and source afterwards. Every selected cache
returned its own current literal without source compilation. The replay
uses `get_code` to inspect constants without executing any fixture code.

The worker checked the full payload digest map, canonical cache paths,
interpreter bounds and checked-hash headers. Prior same-length source
versions seeded stale caches. Packaging generated fresh bytes. The verifier
rejected modified source, modified or missing selected bytecode, missing
digest entries and unlisted caches. Each restored tree verified. After the
run, I compared all 280 current and prior text variants against whole string
constants in both versions of `tests/confinement/test_lsm_package.py`.
There were zero exact matches. Fragments and generated fixtures can overlap.

From the repository root, substitute the actual location of [replay.py](replay.py)
and run `python3 -IBS path/to/package/replay.py --verify`. The [receipt](results.json)
records both cache rosters, loader paths and expected rejection causes.

This check uses the two pinned packaging and guard modules, private files,
inert native markers and local dependency metadata. It verifies manifest
consistency and the unchanged 12 MiB package and 4 MiB file constants.
It does not measure compressed size, verify a package signature, build
or install a package, start services, run the shell worker, or cover
the session and LSM editions.
