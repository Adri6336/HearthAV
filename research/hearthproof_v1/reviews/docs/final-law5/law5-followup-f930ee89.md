# Law 5 final recheck

**Pass on the independent fixtures.** The named diagnostic issue recorded
at `90e999cbe8f5a054ed3be4778b7c69343db4cc60` is resolved at
`f930ee890e415bba4515bedb4c6c2a143cd19fdd`.

* **Offline reports.** All 70 strings matched the expected text through
  `defang_spoof_claims`, `sanitize_untrusted_text` and `text` on both
  revisions. The set includes 17 claim and ordinary-prose pairs in two
  contexts, plus two strings with multiple claims.
* **Python indexing.** Eight inert snippets produced the expected 20
  ordered references, including their line numbers and import contexts.
  Cases combined aliases, nested conditionals, type guards, deferred
  imports, a loader and same-line calls. Four additional functions matched
  the expected cyclomatic complexity, cognitive complexity and nesting.
* **Missing inputs.** I removed `defenses.rs` and `gate.rs` separately from
  each scratch export. With a primed cache and with caching disabled, the
  previous checker raised `FileNotFoundError` in all four checks. The final
  checker returned a single error naming the missing file in all four.
  Each restoration recovered the original cache hit.

I froze the [controls](recheck.py) after reading the changes. None of
the 82 complete input strings matched any of 485 distinct string constants
in the three modified tests. Shared concepts and generated cases remain
possible. The [receipt](results.json) records input and output hashes.
Run the script with `python3 -IBS` from the repository root. The checks
use separate Git exports and static parsing, with C compilation disabled.
They do not measure timing or run a live offline scan.
