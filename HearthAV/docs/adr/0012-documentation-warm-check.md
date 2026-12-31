# 0012. Reuse path and shipment calculations within a documentation check

- **Status** — Accepted
- **Date** — 2026-12-31
- **Scope** — Documentation generation and the build and QA gate
- **Trigger** — CIRS Tier 3 architecture tooling

## Context

The previous validation (`research/hearthproof_v1/history/VALIDATION.md` on branch `codex/research-baselines-parser`)
recorded a 502.95 ms median against a 500 ms budget. With a warm cache
the Rust parser was already idle. A fresh process still rebuilt the same
shipment neighbourhoods, constructed thousands of repeated paths and
loaded the contract checker even after hashing all its inputs.

## Decision

Compute the effective sibling map once per ordered group of edition
directories. The persistent key still depends on the source inventory
and the sorted effective sibling map. File content is checked with SHA-256
on every invocation. Keep the original cache schema and version.

Reuse directory paths, module names and ABI links during that invocation.
Check each distinct Markdown target relative to its document directory.
Count every occurrence, including duplicate broken links. Defer loading
the contract checker until after checking its key, which includes the
checker source and compiler availability. Continue generating all ledgers
and checking their contents in full.

The independent review at `e96df52d` found an older omission in that
key. It included `mesh/mod.rs` while the checker read `mesh/voi.rs`
and `mesh/efuse.rs`. A warm check missed enum string changes in both
files. Derive the Rust and Python source paths from the same IPC and
FFI specification bytes used for hashing. Include the generated Rust
file, literal checker inputs and C trees. A missing checker, missing
source or invalid reference fails the check. The different input set
invalidates the old contract result without discarding unrelated data.

On a fresh checkout, build the Python reference list and its parent
links in one breadth-first traversal. Keep the same assignment order,
same-line import order and lexical ancestry. Inspect simple importer
aliases directly in the AST. Keep the existing text fallback for
unusual loader expressions. The two complexity counters can stop at
names, constants and fieldless nodes because none contain decisions.
Run both cached and uncached comparisons against the checked-in graph.

## Consequences

There is no persistent cache of a successful drift check. Every run
still discovers sources, checks the links and computes the current graph.
Local tables cost memory proportional to the distinct directories and
links. Editing the shipping map, moving a link target or changing source
bytes must invalidate the relevant result. Keep the cold parity checks,
fresh processes and 500 ms median in the [fitness suite](../../tests/docs/test_arch_fitness.py).
Latency depends on the host and concurrent load.
