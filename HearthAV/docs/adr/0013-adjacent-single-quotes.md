# 0013. Preserve separate nodes for adjacent empty quoted parts

- **Status** — Accepted
- **Date** — 2026-12-31
- **Scope** — HearthShell word scanner shared by the lexer and parser
- **Trigger** — CIRS Tier 3 from transitive Python dependencies

## Context

After [literal scanning](0009-hearthshell-literal-scanning.md), the
clipboard comparison (`research/hearthproof_v1/reviews/quotes/PLAN.md` on branch `codex/research-baselines-parser`)
still recorded three candidate misses of the 100 ms target on quoted
text. Both passes issued one string search for every empty quoted part.
These parts matter to consumers of the public syntax tree.

## Decision

Only when the ordinary word scanner is about to open a single-quoted
part, match a run of at least two single quotes. Advance over all complete
pairs. A final odd delimiter opens a new part. The ordinary search then
consumes its text or reports a missing closing quote.

The lexer can advance without constructing nodes. Decomposition must
construct one distinct, mutable node per pair in the original order.
The same scanner serves both paths. Quoting contexts, escape handling,
substitutions, input limits and anomaly reporting are unchanged.

## Consequences and verification

Each match consumes at least two characters. The work and maximum
output size remain linear. Keeping separate nodes costs space but
allows editing one part without affecting the others. The
[boundary tests](../../tests/hearthshell/test_hearthshell_literal_spans.py)
check identity, tails, offsets, diagnostics and the number of searches.
Regrade full public outputs and all paired observations under the
historical protocol (`research/hearthproof_v1/history/PROTOCOL.md` on branch `codex/research-baselines-parser`).
Keep the independent review and the original misses with the evidence.
