# 0010. Bound Rust function spans by the source line count

- **Status** — Proposed
- **Date** — 2026-12-31
- **Scope** — The Rust metrics extractor in the documentation tools
- **Trigger** — CIRS Tier 3 for an architecture fitness tool

## Context

The staged source check measured 276.9 ms against a 250 ms limit on
RC2-01. Its single line contains 43,000 incomplete declarations. The
extractor builds a match list and examines each declaration to find
functions spanning at least 300 lines.

## Decision

Use the existing line index to bound the maximum possible span. If the
whole input has fewer indexed lines than the requested minimum, the
long-function list is empty. Preserve the inclusive boundary. Keep the
comment, string, test-scope and error handling and all other metrics
independent of this check. The cache schema and values stay the same.

## Verification

Keep the existing RC2-01 input and timing limit. Exercise 299 and 300
lines, including a function after incomplete declarations so the general
scanner still runs. Compare the extractor output across the workspace,
check documentation with the cache disabled and repeat the staged build.
No Rust code, shipping component or HearthAudit probe changes here.
