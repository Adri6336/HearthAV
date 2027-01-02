# 0025. Scan quoted shell source paths in one forward pass

- **Status** — Accepted
- **Date** — 2027-01-01
- **Scope** — `scanning_engines`, HearthProbe cross-file import detection
- **Trigger** — CIRS Tier 3 from transitive Python dependencies

## Context

CodeQL alert 33 identified two ways for the Python matcher to consume
`$(...)` inside a double-quoted path. A missing closing quote forced the
matcher to retry combinations of those choices. Even a short line could
stall scanning within the existing 128 KiB archive member limit.

## Decision

Use a regular expression for the command boundary, single-quoted and bare
arguments, and the opening double quote. In the [Python scanner](../../src/scanning/hearthprobe_cross_file.py),
locate the last quote and the last closing parenthesis before it once per
line. Skip from `$(` through the first `)` only when a later quote can
still close the argument. Advance offsets when stripping directory and
variable prefixes to avoid repeatedly copying the remaining path.

## Consequences and verification

The scan takes linear time and retains the [Rust matcher's](../../core/crates/hearth-probe/src/stage2/cross_file.rs)
first-parenthesis rule. Neither scanner evaluates substitutions or parses
nested shell expressions. The [cross-file tests](../../tests/scanning/test_cross_file_taint.py)
cover inner quotes, repeated substitutions, and detection after an
unterminated argument. A worker timeout bounds the regression test.
