# Law 5 follow-up on the contract cache

**Pass for the cache correction, with a diagnostic limitation.** I compared
`e96df52dd1240a208732aff0c70a81d0252e33e5` with
`90e999cbe8f5a054ed3be4778b7c69343db4cc60` in separate Git exports.
Both passed the original checks. I copied six Python modules to new
paths under `HearthAV/review_tiles/`, updated their references in
`native_ffi.json` and `ipc_protocols.json` and regenerated the derived
contract files in scratch. Both clean trees passed all 15 Python binding checks.

I primed a persistent cache and opened a fresh store for each check.
For each row I made one same-length edit, compared the warm and uncached
diagnostics, restored the file, then removed and restored it separately.

| Original file | Relocated path | Single edit |
| --- | --- | --- |
| hearthshell_atlas.py | amber/tiles.py | Final I to H in _CAP_FMT |
| hi_bindings.py | azure/bind.py | HIFileId size guard 72 to 73 |
| hearthshell_sandbox_worker.py | violet/bind.py | HsConfinementStatus guard 56 to 54 |
| hearthshell_lex.py | ochre/bind.py | HsBenchResult guard 56 to 57 |
| hearth_mesh_rules.py | ochre/tiles.py | PLANE_STATIC value static to satin_ |
| preferences_store.py | opal/defaults.py | First sweep_minutes key to sweep_minutex |

The old warm checker reused success for all twelve changed or missing
files. The correction rejected all twelve and matched the uncached
diagnostics for all six edits. Restoring each valid input recovered the
cache hit. Both rejected missing specification files. Only the correction
reported a missing checker or contracts directory.

Removing `core/bins/hearthd/src/defenses.rs` or `gate.rs` raised
`FileNotFoundError` from `_check_contracts_cached` on both revisions.
This stops validation but skips the usual error list. Missing `wall.rs`
now returns a structured error. These checks used the real static checker
with compiler discovery disabled. They provide no timing, ABI compilation
or full-tree drift result.
