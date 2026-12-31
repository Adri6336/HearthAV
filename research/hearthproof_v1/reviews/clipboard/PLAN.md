# Clipboard timing follow-up

31 December 2026 UTC · Registered after exploratory profiling and before
the additional clipboard code change. This is a maintenance check for
both programmes, separate from any hypothesis decision.

The implementation in `f930ee890e415bba4515bedb4c6c2a143cd19fdd`
retains the gate examined in the [parser reviews](../README.md). The
full suite on `90e999cb` missed two shell timing limits under concurrent
load. The first case overran 150 ms in the H2b test. The combined
classification and translation of aliases overran 250 ms. Both are
public, previously measured controls. Profiling pointed to repeated
classification of line joins, line-local searches and Unicode checks.

1. Compare that frozen product to the next committed gate change.
   Keep the lexer, parser, translator, all four H2b inputs, the separate
   alias test and the audit instruments fixed. Preserve the 150 ms and
   250 ms limits. Keep the integrated comparison against `6041cee6`.
2. Require exact equality of the complete gate decision, normalised text
   and notes, and extracted text and status. Reuse the 5,000
   [existing controls](../../history/parser_check.py). Include consecutive
   and alternating lines, all four H2b inputs and the previously
   published independent text pairs. Reuse counts as a regression test.
   Keep tests of actual results distinct from a before/after agreement.
3. Time the four H2b inputs separately in fresh processes. Use six
   alternating pairs and retain all timings, including misses.
   Report elapsed time and process CPU time separately. A faster median
   cannot excuse a changed decision or a failed safety check.
4. Run the [shared comparison](../../history/PROTOCOL.md) on the
   immediate change as well as the integrated result. Keep the single
   host, workload limits and static audit interpretation in view.
   Seek separate Law 4, Law 5 and architecture review on the committed
   result. No clipboard contents from a real user enter this work.
