# 0014. Share source discovery during one documentation check

- **Status** — Accepted
- **Date** — 2026-12-31
- **Scope** — Documentation checks in the build and QA tools
- **Trigger** — CIRS Tier 3 architecture tooling

## Context

The [earlier changes](0012-documentation-warm-check.md) reduced both cold
and warm time. The second paired measurement (`research/hearthproof_v1/reviews/docs/README.md` on branch `codex/research-baselines-parser`)
still had a 509.48 ms median against the 500 ms warm budget. Five passes
enumerated the source tree with the same exclusions. The subsystem
renderer repeatedly split the same service commands.

## Decision

Each enabled cache instance represents one invocation. Collect an
immutable sequence of directories and names for each source root.
The system unit, ABI, Python source, C and shell metrics and research
boundary checks use the same listing. Each keeps its own matching and
ordering rules. Markdown, contracts and other checks with different
scopes keep separate discovery. Uncached checks enumerate afresh.
Resolve the nearest folder owner once per parent and index complete
command arguments once per service. Only absolute destinations match.

The listing stays in memory. Every invocation rediscovers sources,
hashes regular inputs and compares all generated output. Keep the
cache schema and version. The two descriptor readers in `cache_store.py`
open regular inputs and the cache without following a final symlink or
waiting for a FIFO writer. When a source read is short, read the remainder
before computing its digest. Other generator file reads remain unchanged.

The independent inventory review (`research/hearthproof_v1/reviews/docs/inventory-law4/README.md` on branch `codex/research-baselines-parser`)
found that the previous unit collector kept records of removed paths.
After a complete pass, discard inactive keys for that pass only. Apply
this also to Rust IPC locations and Python audit symbols. Keep unrelated
entries intact. The cache contains no authority over the file inventory.

## Consequences and controls

Memory grows with the number of files. Like the per-run digest table,
the directory list assumes a stable checkout while a command runs.
It gives no atomic snapshot across concurrent writes. Rerun after
concurrent edits. A new process must see every addition, move and
removal. The [graph tests](../../tests/docs/test_doc_graph.py) exercise
these transitions, nested ownership, Markdown scope and service links.
The [fitness tests](../../tests/docs/test_arch_fitness.py) check short
reads, special files, content changes, parity and elapsed time.
RC-HS1-04 checks that both readers use the single shared flags
definition and that it combines `O_NOFOLLOW` and `O_NONBLOCK` by OR.
This structural check complements the descriptor tests.
Keep all timing outcomes under the comparison plan (`research/hearthproof_v1/reviews/docs/INVENTORY_PLAN.md` on branch `codex/research-baselines-parser`).
