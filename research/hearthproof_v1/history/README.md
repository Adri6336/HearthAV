# Replaying historical baselines

[HearthProof](../README.md) and [Unified Threat Detection](../../unified_threat_detection_v1/README.md)
share this [measurement protocol](PROTOCOL.md). Each decision has a
before-and-after source comparison alongside its own evidence. The
[HearthProof notebook](../LAB_NOTEBOOK.md) and
[Unified notebook](../../unified_threat_detection_v1/LAB_NOTEBOOK.md)
link each decision to its comparison.

The [parser follow-up](FINDINGS.md) measures the repaired implementation
against both the integrated pre-change product and the programme baseline.
It leaves the original decisions and their timings in place.
See [integration results](VALIDATION.md) for package, GTK and cache checks.
The [independent reviews](../reviews/README.md) record the subsequent
Law 4, Law 5 and architecture decisions and their replay instructions.

Open **Comparisons** in the [local GTK viewer](../gui/study_viewer.py)
to see the source revisions, scanner control, AM-23 medians, veto counts,
missed targets and overall verdicts for either programme. The viewer
regrades the paired source evidence in the background when you open
the tab. A missing or altered record produces a warning. The other tabs
remain available. The text tracker also lists the four product comparisons
and the AM-38 target separately from its scalar value.

```sh
python3 -IB research/hearthproof_v1/gui/study_viewer.py
```

## Read the results

| Decision | Source pair | RV-A-05 | AM-23 median of six maxima, ms | Runs above 250 ms |
| --- | --- | --- | ---: | ---: |
| H5a | [68b4324a → e9a1c8d0](archive/68b4324a9787-e9a1c8d0cb37/comparison.json) | Fail → Fail | 235.67 → 233.78 | 1 → 0 |
| H1 | [68b4324a → 683e7873](archive/68b4324a9787-683e7873f244/comparison.json) | Fail → Fail | 242.13 → 242.52 | 2 → 0 |
| H2, H8, H9 | [46fcaa8e → 12a4d50f](archive/46fcaa8e293a-12a4d50ff754/comparison.json) | Fail → Pass | 243.40 → 242.01 | 1 → 0 |

The H5a pair has identical product trees. Variation on that control alone
is enough to caution against attributing an isolated latency crossing to
a code change. The later C1 pair includes the [scanner repair](../../../HearthAV/docs/adr/0007-manual-http-call-evidence.md).
Its dedicated test caught the difference. Each pair had identical values
on 28 non-timing S1 metrics. All 36 runs missed both the parser target
and the strict service protection target. A passing scanner check grants
no extra credit to the hypotheses or the other 41 unmeasured metrics.

## Follow-up comparisons on 31 December 2026

The [independent reviews](../reviews/README.md) and
[validation record](../reviews/VALIDATION.md) accompany four additional
comparisons. These rows describe engineering work. They leave the
hypothesis decisions and the six earlier archives intact.

| Scope | Source pair | AM-23 median of six maxima, ms | Runs above 100 ms | Lost paired targets |
| --- | --- | ---: | ---: | --- |
| [Clipboard](../reviews/clipboard/README.md) | [f930ee89 → 4201d1f5](archive/f930ee890e41-4201d1f56537/comparison.json) | 111.20 → 107.07 | 4 → 3 | Blocks 3 and 6 |
| [Quote runs](../reviews/quotes/README.md) | [b8de75e9 → 56085b36](archive/b8de75e9e249-56085b3675fb/comparison.json) | 91.37 → 56.68 | 2 → 1 | Block 5 |
| Integration | [6041cee6 → 71fc4e45](archive/6041cee670ec-71fc4e45e758/comparison.json) | 82.12 → 51.44 | 0 → 0 | None |
| [Optional build](../reviews/packaging/README.md) | [71fc4e45 → 98822095](archive/71fc4e45e758-98822095612d/comparison.json) | 59.76 → 57.00 | 0 → 0 | None |

All four comparisons kept RV-A-05 passing on both sides and had no
AM-23 veto. The first two still flag a loss when an individual pair
crosses the target. These series ran at different times. Compare
revisions within a row. On integration the median within-pair change
was −31.39 ms. All six candidate maxima were between 48.28 and 53.26 ms.

The [service checks](../reviews/gates/README.md) explain the change in
AM-38. No-new-privileges coverage stayed at 12/12. Strict protection
rose from 10/12 to 12/12 of those services. The integrated target was
met in 0/6 then 6/6 S1 runs. All 31 measured S1 targets passed on the
integrated candidate. The optional build preserved all measured targets
on both sides, including AM-38 in 6/6 runs each. That comparison uses a
fresh set of measurements at the shared revision. Neither comparison
establishes package size or startup behaviour. The full 72-metric verdict
remained inconclusive.

## The original static audit

The [original saved report](../../auditing-methods/reports/hearthav_static_audit_baseline.json)
predates the current S0 and S1 instruments. The [reference check](static_reference.py)
replays the catalogue, evaluator and two inputs from `477953c7`. It
requires the complete result published at `097cd1e5`, including input
hashes, allowing only the generation time to differ. It then applies
that same evaluator to the graph and manifest of the checked-out commit.
The joint regrade includes this check. To inspect another local ancestor,
pass its full commit ID.

```sh
python3 -IBS research/hearthproof_v1/history/static_reference.py
python3 -IBS research/hearthproof_v1/history/static_reference.py --candidate "$(git rev-parse 68b4324a)"
```

The original input hashes differ from those at `4932b1f8`. After
accounting for the repeated input hash on each row, all 72 rows agree.
Only AM-41, AM-61, AM-63, AM-64 and AM-70 have a positive sample count.
The legacy tool reads `caps` for AM-38, while the two graphs use
`ambient_caps` and `bounding_caps`. Its zero denominator gives no service
coverage. The tool also records a fixed drift result for AM-63. Verify
drift separately with `python3 HearthAV/tools/gen_docs.py --check`.
This check establishes continuity of the old report. It cannot measure
the scanner or parser. Use the paired S1 runs and scanner control above.

## Verify offline

Use a full Git checkout with Python 3.10 or newer. The first command checks
both notebooks and regrades the card and product comparisons. The second
also checks the original static audit, parser follow-up, archived reviews
and original programme evidence.
It needs a C compiler and runs the pinned research tools in private storage.
Neither command runs a historical product, starts a VM or appends to the
audit ledger. The history **tests** below also run trusted host workers
on public data. They require the study history and a Linux host.
Keep the registration, evidence and archive commits in the branch history
when merging. Squashing or rewriting them breaks the pinned ancestry checks.

```sh
python3 -IB research/hearthproof_v1/scripts/study_tracker.py
python3 -IB research/hearthproof_v1/scripts/verify_evidence.py
python3 -IB -m unittest discover -s research/hearthproof_v1/history
python3 -IB -m unittest discover -s research/hearthproof_v1/scripts
```

To check the [GTK comparison page](../gui/test_comparisons.py) on
a private display, run the smoke check and switching test below.
The test supplies a missing recording and a changed report at read
time. It never edits the archived files. It also checks that a late
failure from the previous programme cannot overwrite valid results.

```sh
(
    set -e
    gui=research/hearthproof_v1/gui
    export GTK_THEME=Adwaita GDK_BACKEND=x11 NO_AT_BRIDGE=1 HEARTHAV_GTK_TESTS=1
    display="-screen 0 1600x1000x24 -nolisten tcp -extension GLX"
    xvfb-run -a -e /dev/stderr -s "$display" python3 -IB "$gui/study_viewer.py" --smoke
    xvfb-run -a -e /dev/stderr -s "$display" python3 -IB "$gui/test_comparisons.py" -v
)
```

The [joint C1 checker](../scripts/verify_c1.py) stages the scanner repeat's
declared product files and original checker from `12a4d50f` in private
storage. The frozen checker still rejects any byte change in those inputs.
The standalone C1 commands inside the historical study expect that
revision's product files. Use the joint checker on later worktrees.
The [compatibility tests](test_c1_compatibility.py) also run the original
C1 unit tests on their own sources. They replay the locked 20-file
worker on the 10,371 public rows at the original control, the first
parser repair, integration and the optional build. That pack covers the parser
and word reader. The [clipboard gate](../reviews/clipboard/README.md)
has separate tests outside the pack.

The readable `comparison.json` records per-metric ranges, sample sizes,
median values, median within-pair deltas (after minus before) and one-based
miss and veto rounds. A missing endpoint has no delta. The adjacent
`runs.json.gz` holds the original full bundles in acquisition order.
[Regrading](grading.py) checks the exact schedule, catalogue, coverage,
schema, per-metric detail hashes, verdicts, AM-23 case outcomes and exit
codes. [Verification](compare.py) recomputes the report and checks both
files against their first Git publication. These are local, unsigned
records. Their provenance assumes trusted Git history and a trusted host.
The CLI shows all candidate misses and verdicts, including unchanged
misses that do not trigger a new review flag.

## Record the next decision

1. Before changing the product, record its full Git commit as the
   phase base in the applicable programme's `state/STATE.json` under
   `git` (for example `c2_base`). Commit that registration while the
   `HearthAV/` tree still matches. Keep the original programme baseline.
2. Commit the candidate and its own hypothesis-specific evidence. Use
   that exact commit for `commit_sha`. Run the comparison below before
   publishing the card. The same endpoints can serve multiple cards.
3. Inspect all differences and record any failures in the study review.
   Commit the complete pair in this directory's `archive/` before
   publishing with [the tracker](../scripts/study_tracker.py). Both
   accepted and rejected cards require evidence. New phases still need
   their own independent regrade and a versioned extension of the
   existing C0/C1 locks.
4. Repeat the joint verification. Keep a different immediate pre-change
   comparison separately when other product changes fall inside a phase.

## Run a fresh comparison

Use a quiet Linux host as a regular user with the native build toolchain
and the normal HearthAV Python test dependencies. **Only measure reviewed
local ancestors.** This command executes their build scripts and product
code. Temporary source directories and private homes do not isolate
untrusted code. Only committed files enter the pair.

```sh
study=research/hearthproof_v1/history
out=$(mktemp -d)
base=$(git rev-parse 68b4324a)
candidate=$(git rev-parse HEAD)
python3 -IB "$study/compare.py" capture --base "$base" --candidate "$candidate" --out "$out"
python3 -IB "$study/compare.py" verify --base "$base" --candidate "$candidate" --out "$out"
```

For a new registered pair use the phase base and the evidence commit,
with `--out "$study/archive"`. Use a fresh parent for a repeat. The
collector refuses to overwrite a pair. Capture exits 0 with no review
flags, 1 after saving a candidate veto, lost target or failed scanner
control, and 2 for invalid or incomplete evidence. Verification exits 0
for faithful records including recorded failures. Review all persistent
misses even when no new flag appears.

The [collector](snapshots.py) uses exact Git blobs and fresh workers,
including rebuilt native helpers. It requires the same measurement
instruments and native hashes. A changed catalogue, probe or native
implementation needs a separately reviewed comparison version. Retain
the old evaluator and recordings for earlier claims.
