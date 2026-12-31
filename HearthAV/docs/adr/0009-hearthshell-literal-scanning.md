# 0009. Scan literal shell text in spans

- **Status** — Accepted
- **Date** — 2026-12-31
- **Scope** — The HearthShell lexer, word parser and clipboard classification gate
- **Trigger** — CIRS Tier 3 because of transitive reach. Extends the
  [AM-23 checks](0004-hearthaudit-v1-epistemic-auditing.md).

## Context

The existing brace prepass avoids repeated searches for closing braces.
Profiling the fixed audit cases still finds three Python walks over long
literal words. The lexer examines each character. The brace prepass builds
a stack even when there is no possible list or range. Decomposition then
revisits each opening brace. Some runs exceed the existing wall-time veto.

## Decision

Skip spans only where the existing grammar cannot act. Stop at every
operator, separator, escape, quote and substitution introducer. An opening
brace needs a closing brace and a comma or a double dot to produce an
expansion. If those necessary conditions are absent it can remain literal.
Keep the existing expansion scanner wherever they could hold. Preserve
the AST, diagnostics, source offsets, token and byte limits, gate decisions
and every watchdog. Add no runtime research dependency or native interface.

The existing gate timing test also identified repeated prompt processing
and source-format checks. Reuse prompt preparation for adjacent identical
lines within one paste. Join every line in order. Count repeated Python
and Rust source hits with their original multiplicities. Reuse a folded
line check only for the existence test in spoof detection. Keep the
original text for the positive result. Check necessary punctuation before
trying the full INI, YAML, TSV and equation rules. No cache survives a call.

The clipboard follow-up (`research/hearthproof_v1/reviews/clipboard/PLAN.md` on branch `codex/research-baselines-parser`)
extends this decision to line joins. Reuse facts about equal adjacent
lines and advance the join state for every occurrence. Test distinct code
points in bounded chunks only for the presence of invisible characters.
Preserve the original ordered input for removal and classification.
A document without a sink can skip the line searches. This depends on
the sink expression matching the same way before a newline as it does
at the end of a line. Revisit that condition if the expression changes.
Positive decisions still require the original same-line checks.

A review case (`research/hearthproof_v1/reviews/clipboard/README.md` on branch `codex/research-baselines-parser`)
found a pre-existing miss at the start of a later line. Include the
preceding whitespace for token recognition after checking for comments.
Keep the end of both searches on the same line. This is a correctness
change, separate from the timing comparison.

The [quote follow-up](0013-adjacent-single-quotes.md) covers the
separate decision to recognise spans of empty quoted parts.

## Verification and trade-offs

Use the paired protocol (`research/hearthproof_v1/history/PROTOCOL.md` on branch `codex/research-baselines-parser`),
direct boundary tests and the existing HearthShell suites. Check long
prefixes followed by real syntax and escaped or unmatched delimiters.
Run the unchanged HearthAudit workload in fresh processes. A future
grammar extension must update the literal stop set and equivalence tests
together. The per-paste line counts use memory proportional to distinct
text within the existing input limit. Test repeated prompt, configuration,
source and mixed-script cases. Retain independent review before merging.
