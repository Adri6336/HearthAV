# Independent review and follow-up

Three separate AI reviewers examined the committed sources without changing
the implementation. They worked independently of each other and the author.
This is technical review only. Maintainers retain the decision to accept
each proposed ADR and authorise a release.

## Review outcomes

The [validation record](VALIDATION.md) connects the engineering work to
the [source comparisons](../history/README.md). The [Law 4 accounting review](law4/integrated-166b77c1.md)
independently reconciled 42 additional bundles, including both lost
paired targets. The optional build has a separate [14-bundle comparison](packaging/optional-pair.md).
No decision card changed.

| Review | What the check established |
| --- | --- |
| [AM-38 and Activity](gates/README.md) | Manager-visible mounts were necessary for the two permission services. Both historical misses are retained in seven guest logs. The Activity controls fit in all 192 candidate layouts. |
| [Documentation](docs/README.md) | Independent checks found missing contract invalidation and unused cache keys. Both have regression tests. Timing receipts preserve each of the four comparisons. |
| [Clipboard](clipboard/README.md) | A same-line helper missed one expectation in both revisions. Its correction passed the original nine labels. |
| [Quote runs](quotes/README.md) | Parsing kept separate, editable parts for paired quotes. Two independent suites and the original parser controls checked preservation. |
| [Optional packages](packaging/README.md) | Five editions preserve the source inventory. Independent fixtures, real builds, staged workers and a CPython 3.10 guest cover different parts of the change. |

### Reproduce the checks

From a trusted full checkout, run the archived checks without launching
any service, guest, graphical session or performance measurement.

```sh
review=research/hearthproof_v1/reviews
python3 -IBS "$review/replay.py" --archive-only
python3 -IBS "$review/packaging/verify.py"
python3 -IB research/hearthproof_v1/scripts/verify_evidence.py
```

The joint checker includes the archive regrade and the historical
source comparisons. It requires a C compiler. For a fresh replay of
the independent non-graphical fixtures, use the following command.

```sh
python3 -IBS research/hearthproof_v1/reviews/replay.py --followups
python3 -IBS research/hearthproof_v1/reviews/packaging/verify.py --followups
```

This also regrades the stored timings and guest logs. It does not time
the fixtures again or start a guest. See the [GTK reviewer’s notes](gates/paired_review.md)
and the [guest protocol](gates/README.md) for their separate requirements.
The public inputs cannot count again as blind evidence.

## Parser and documentation extractor at 6041cee6

The [original integration record](../history/VALIDATION.md) identifies
the outstanding reviews. Each reviewer compared `b68164fa` with `6041cee6`
using local Git objects. Their complete observations and scripts are here.

| Review | Decision | Limits |
| --- | --- | --- |
| [Law 4](law4/README.md) | Accept preservation and accounting. All 1,583 shell and 109 Rust comparisons agreed. All six source comparisons regraded. | One expectation missed on both sides. No repeat timing claim. |
| [Law 5](law5_review.md) | All 340 pairs agreed across revisions and replay orders. | No exact reuse of the measured public inputs. Some normalised patterns overlap. |
| [Architecture](adr-review-6041cee6.md) | No blocker for [0009](../../../HearthAV/docs/adr/0009-hearthshell-literal-scanning.md) or [0010](../../../HearthAV/docs/adr/0010-rust-function-span-bound.md). | The earlier manual scanner comparison applies to the tested views. A unit-file-only change to AM-38 would be unsafe. |

The word budget is inclusive. Both the command and array parsing loops
record the item that reaches 2,048 and then flag the limit. Keep this
conservative behaviour, its diagnostic and the original reviewer expectation.
The reviews apply to the frozen changes. Public controls are now regression
tests and cannot count again as unseen evidence.

Run the following from a trusted full checkout with CPython 3.10.12 and
the recorded Git ancestors available. The commands process inert inputs.

```sh
python3 -IBS research/hearthproof_v1/reviews/replay.py
```

## Follow-up design

Use `6041cee670ec769768b95f9844b3054f9e5d0e89` as the integrated baseline.
Apply the same [historical protocol](../history/PROTOCOL.md) to the frozen
candidate. Preserve both the scalar and target state of AM-38 and all
earlier misses. The static audit cannot determine whether a permission
mark covers the intended mount.

* Use offline disposable guests. Require a private read-only service root,
  dropped setup capabilities and seccomp alongside real allow and deny
  checks from outside the service namespace. Check unsupported mounts,
  loss of coverage, incorrect startup descriptors and recovery. Keep
  existing audit and parser instrumentation fixed.
* Check the entire Activity toolbar and filters at normal, compact and
  scaled sizes across all shipped themes. Include resizing a live page.
* Compare cold and warm generated bytes. Preserve SHA-256 invalidation,
  link checks and the existing three-process median ceiling of 500 ms.
  Report individual runs in a paired fresh-process comparison.

The planning observations include an initial guest experiment and layout
prototype. These are engineering checks, with no new hypothesis score.
