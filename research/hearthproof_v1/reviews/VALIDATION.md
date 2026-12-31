# HearthAV review and verification

31 December 2026 UTC · HearthProof v1 and Unified Threat Detection v1

**AM-38 passed, all 192 tested Activity layouts fit and all six warm
documentation blocks met the 500 ms target.** During the staged check
we also found three oversized packages. The final build fits the original
limits at the cost of slower startup for fresh optional shell workers.

The [integrated comparison](../history/archive/6041cee670ec-71fc4e45e758/comparison.json)
uses `6041cee670ec769768b95f9844b3054f9e5d0e89` as the previous branch tip and
`71fc4e45e758499505bcd88535f0d87059df44be` as the integrated product.
The [package comparison](../history/archive/71fc4e45e758-98822095612d/comparison.json)
uses that endpoint as its baseline and tests the final product at
`98822095612d5ed297bbb0d1c6c049d59547758b`. The original hypothesis
decisions and all six earlier comparisons stand.

## Independent reviews

Three separate AI reviewers examined the frozen revisions. They
found no remaining architectural blocker within the reviewed scope.
ADRs [0009–0015](../../../HearthAV/docs/adr/README.md) remain proposed.
Maintainers retain acceptance and release authority.

* [Law 4](law4/README.md) compared 1,583 shell inputs and 109 Rust
  snippets. All paired outputs agreed. Both revisions flagged the word
  limit at word 2,048, one word earlier than the reviewer expected.
  The diagnostic is preserved and now has a boundary test.
* [Law 5](law5_review.md) checked 340 pairs in both replay orders.
  All 680 inputs produced matching outputs. The fixtures are now
  public regression tests. They cannot count as unseen evidence again.
* The [architecture review](adr-review-6041cee6.md) ruled out changing
  the service directives alone. A guest reproduced that failure.
  Later reviews informed the [mount checks](gates/README.md),
  [cache corrections](docs/README.md) and [package checks](packaging/README.md).

## Integration

| Check | Before | After | Interpretation |
| --- | ---: | ---: | --- |
| AM-38 strict protection among capability-holding services | 10/12 | 12/12 | All 12 retained `NoNewPrivileges=yes`. The score stayed at 1.0. The target changed from fail to pass. |
| AM-38 strict protection among all services | 17/22 | 19/22 | The census covers 27 total units. |
| Activity views with horizontal scrolling | 72/192 | 0/192 | Enabled actions, labels and forward tab order matched. |
| Activity views with an action beyond the viewport | 54/192 | 0/192 | The two button groups wrapped in 72 candidate views. All search hints fit. |
| Warm documentation blocks within 500 ms | 0/6 | 6/6 | Median of block medians fell from 538.96 to 416.00 ms. One candidate process reached 625.23 ms. |
| AM-23 median maximum across five cases | 82.12 ms | 51.44 ms | All six integrated pairs met the 100 ms target. The two earlier follow-ups each retained a lost-target flag. |
| RV-A-05 scanner control | Pass | Pass | Earlier H1 and H5a scanner failures remain in their original records. |

**Both audit scopes remain inconclusive.** S0 measured 7 of 72 metrics.
S1 measured 31. The integrated candidate met all measured targets in
each S1 run. AM-66 uncertainty remained 0.40 against a 0.15 limit.
External evidence is missing. The [independent tally](law4/integrated-166b77c1.md)
and [package addendum](packaging/optional-pair.md) cover 56 new bundles
and 4,032 metric rows. The regrade checks the consistency of recorded
evidence. Field efficacy remains unmeasured.

## Activity at 800 × 600

Previously, the right edge clipped the Safe list tab, partial-scan
option and Restore button. All three now fit. The action groups occupy
two rows in this view. Each image opens at its original size.

| Before · `6041cee6` | After · `98822095` |
| --- | --- |
| [![Activity with controls cut off at the right](activity/6041cee6.png)](activity/6041cee6.png) | [![Activity with the full controls visible](activity/98822095.png)](activity/98822095.png) |

Both clean checkouts ran the [GTK harness](../../../HearthAV/tests/desktop_ui/appearance_review.py)
on a private display with synthetic status and
`--pages Activity --themes classic --size 800 600`.
The [independent measurements](gates/paired_results.json) cover the
full layout comparison.

## Findings that changed the implementation

* [Permission gates](gates/README.md) · In the old execution guest a
  harmless launch succeeded after readiness. Adding strict protection
  alone also left the interpreter control unprotected. The two matching
  unit and helper pairs now use a verified manager-supplied descriptor
  to mark the intended mount. Seven offline KVM runs reproduced both
  expected failures, one passing baseline and four passing candidate
  configurations. The checks include allowed controls, denied
  operations, dropped capabilities, mount loss, refusal of incorrect
  descriptors and recovery.
* [Activity](gates/paired_review.md) · Two groups wrap at the available
  theme width. The independent GTK checks covered three themes, four
  widths, two scales, two DPI settings and four states. The repository
  suite separately exercises all seven themes and live resizing.
* [Documentation cache](docs/README.md) · The initial review caught
  two same-size enum edits that escaped warm validation. The correction
  covered all 75 observed inputs. A later check found retired keys for
  service files, audit symbols and IPC locations. Repeated collection,
  moves, edits and removal now preserve the original outputs and discard
  only obsolete keys. RC-HS1-04 follows the shared flags to both opens.
* [Clipboard](clipboard/README.md) and [quote parsing](quotes/README.md) ·
  Independent review found a shared line-boundary error. The corrected
  helper met all nine expectations. The repeat matched 21,132 public
  controls. Separate quote checks preserved editable parts and all 5,000
  reference fingerprints.
* [Rescue reports](rescue_check.py) · Grouping word boundaries preserved
  all 30,000 generated outputs and the original digest. On a loaded host
  twelve alternating pairs on 200,000 plain letters gave medians of 64.69
  and 15.99 ms. Two other input groups still saw isolated wall time misses.
  This exploratory timing is separate from the unchanged 50 ms test.

## Optional package follow-up

The [five-edition comparison](packaging/README.md) reproduced the old
overruns in the Python site, AppArmor session and LSM packages. Removing
44 redundant shell caches retained all 140 Python source and launcher
entries, 37 worker preloads and 22 checked caches in each affected edition.
All 29 negative installer cases stopped before authorisation. The five
host builds repeated byte for byte. The LSM package has the smallest
margin at 66,728 bytes below 12 MiB.

At normal priority, time to the first worker reply rose from 762.47 to
1,131.66 ms at the median. All 24 starts across both series passed the
six-second limit with matching replies and confinement. Four additional
offline guests passed the Python site, enforcing AppArmor session, active
LSM and unavailable LSM checks. The optional site extension is specific
to CPython 3.10 and depends on site processing.

The separate comparison preserved AM-38 in 6/6 runs on both sides.
All 31 measured S1 targets passed. AM-23 medians were 59.76 and 57.00 ms.
The median within-pair change was −0.45 ms. Two pairs were slower.

## Deployment and review limits

Deploy each optional service together with its corresponding helper.
The [manager mount decision](../../../HearthAV/docs/adr/0011-manager-mount-permission-gates.md)
describes unsupported layouts, namespace assumptions and the coverage
gap when a listener stops. The runtime tests used Linux 6.8.0-163
and systemd 255. The [guest receipt](gates/guests/receipt.json) covers
`fb458a0c`. The GTK comparison covers `e7826f19`. The joint verifier
checks that the relevant files match the integrated product. No host
service was installed or enabled. Two builds of the unsigned development
shield matched the tracked file. No release was signed.

## Evidence integrity

The [joint verifier](../scripts/verify_evidence.py) checks the 127 original
review files at `73a80b9e`, 29 package files at `11f1f7de` and two
screenshots at `a53b4601` against Git before replay. It leaves the
top-level index open for updates and checks both product comparisons.
Tests rejected edits to timings, guest logs, screenshots and reviews. The
[compatibility test](../history/test_c1_compatibility.py) replayed all
10,371 public requests with the locked 20-file worker on four revisions.
The replies, static views and stress corpus matched the original bytes
each time. The worker excludes the clipboard gate and does not test a
fresh kernel or unobserved traffic.

The GTK notebook smoke test rendered both programmes and all eight
pages. A separate switching test at a width of 940 pixels showed eight
comparisons for Unified and ten for HearthProof, with no horizontal
overflow. A missing recording and an altered report each hid the
comparison table and displayed a warning. The other tabs remained
usable. Restoring the original files restored the results. The test used
the optional package recording at `5497ac52` in a private checkout and
display. A [repeatable GTK test](../gui/test_comparisons.py) now simulates
both faults and a late error from the previous programme, without
writing into the archive. The [documented display settings](../history/README.md)
work in the isolated lab, where the default Xvfb setup failed to initialise.

## Verification record

The [replay commands](README.md) passed, including the 18 history,
27 research script and 19 Unified C0 tests. All nine tests of the
guest, clipboard and documentation receipts passed. The GTK reviewer’s
separate replay reproduced the stored observations. All 300 HearthShell
tests passed in an isolated checkout with private loopback and local
ClamAV data. The command sandbox alone had denied two loopback
fixtures and interrupted one ClamAV run.

HearthScale classified the 51 product and engineering paths as Tier 3
across six subsystems. At `ccd77dbd` the architecture audit reported
no upward edges and a maximum strongly connected component of one.
The registered privileged code count fell from 147,461 to 147,460
against a ceiling of 147,463. The existing census omits
`confinement/exec-gate/gate.c`. Across the three changed privileged
sources the [independent count](gates/law4/README.md) grew by two
lines. No budget increased.

C verification passed for all 32 active contracts, with 32 of 38
covered overall. Eleven mandatory rules passed. The existing
`A3-DIV-001` mesh observation difference remains documented.
The HearthScale backtest at that revision met H10 and H11.
Sentinel's blocking precision was 27.15% against 60%. Advisory hit
rate was 40.24% against 25%. It remains advisory. Those labels refer
to the architecture tool, separate from the Unified hypotheses.

All four BPF portability tests passed in the offline container and
again with Clang 14, LLVM stack analysis and the host's libbpf 1.8.
All 92 supplied files matched the product checkout. The offline Rust
1.95.0 workspace run at `71fc4e45` passed 491 tests with seven ignored.
Strict rustdoc checks passed on all 24 members. The installed 1.94
toolchain was too old. No Rust source changed in the package follow-up.

At `98822095`, the clean staged harness completed with
`--audit-s1 --gtk --system-gate`. The ClamAV self-test, native
permission checks and three package builds passed. All seven
package receipt tests passed.
The cached and cache-disabled checks reproduced all seven generated
files. All 4,334 documentation links resolved.

**All 2,797 distinct source tests passed.** A discovery check confirmed
that the two source selections below are disjoint and together match
`test*.py`. Both runs used a full checkout. The earlier cold and warm
documentation, clipboard, alias and rescue checks all passed at their
original limits.

| Run | Reported tests | Passes | Skip notices | Elapsed |
| --- | ---: | ---: | ---: | ---: |
| Source `test_*.py` | 2,784 | 2,784 | 0 | 830.890 s |
| Source [`tests.py`](../../../HearthAV/tests/scanning/tests.py) | 13 | 13 | 0 | 15.589 s |
| Staged `test*.py` | 2,789 | 2,774 | 16 | 919.515 s |

The staged log contains 2,774 pass markers and 16 skip notices.
Fifteen individual skips count towards the reported total. One notice
comes from [class setup](../../../HearthAV/tests/docs/test_hearthscale_tools.py)
because the reduced tree omits the generated graph. Python excludes
all eight methods of that class from its run count. All eight passed
in the full checkout. The staged tests overlap the source suite.

The following commands reproduce the principal product checks. Use
separate clean checkouts for the staged and source runs, with a private
home, display, loopback network and local ClamAV test data. The host
source run used the same Clang and libbpf headers as the
[host package check](packaging/HOST_PLAN.md). Set `DEP_BPF_INCLUDE`
to the directory containing `bpf/bpf_helpers.h` when those headers are
outside the system include path.

```sh
python3 -IB HearthAV/packaging/check-source.py "$header_root" --audit-s1 --gtk --system-gate
```

Run the following in the source checkout.

```sh
(
    set -e
    export HEARTHAV_GTK_TESTS=1 GDK_BACKEND=x11 GTK_THEME=Adwaita NO_AT_BRIDGE=1
    display="-screen 0 1600x1000x24 -nolisten tcp -extension GLX"
    for pattern in 'test_*.py' 'tests.py'
    do
        xvfb-run -a -e /dev/stderr -s "$display" \
            python3 -B -m unittest discover -s HearthAV/tests -p "$pattern" -v
    done
)
```

## Earlier attempts

The staged run at `e96df52d` had one failure in 2,770 tests, with 16
skips. The rescue limit was exceeded at 54.97 ms. The source run at
`90e999cb` had four failures, one error and one skip in 2,766 tests.
The cold documentation subprocess timed out at 30 seconds and the
warm median was 580.06 ms. Clipboard, alias and rescue checks reached
177.87/150, 282.62/250 and 70.21/50 ms. An intermediate clipboard
recheck still reached 153.75 ms. A later documentation run at
`66a5c76e` caught the stale invariant rule. The corrected suite passed
all 187 tests. At `71fc4e45` the staged tests passed, then the Python
site package exceeded its limit by 120,500 bytes. That failure led to
the [separate comparison](packaging/PLAN.md).

The first full source attempt at `98822095` received SIGTERM after
902 completed tests during a local TLS fixture. The cause of the signal
is unknown. All 14 certificate tests passed in an isolated repeat,
including the ten loopback scenarios. The interrupted attempt is
excluded from the completed suite count. Every original budget remains
in force.
