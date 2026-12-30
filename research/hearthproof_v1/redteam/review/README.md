# Independent H1 gate review

## First freeze · REVISE

I reviewed verifier `18f5f4b632b39e91847c45657179f77389ce72b9` against the [C0 registration](../../DEFENSE_METRICS_SPEC.md). The proof cases passed. An independent report-contract check exposed a separate error. Incomplete checker reports sometimes earned a definite disposition despite the requirement to treat malformed reports as infrastructure failures.

* [P-A](../pa/README.md) was frozen before the reviewer accessed the implementation. The additional [16 pairs](pairs.json) were frozen at `addc2e041484d640bc13b1946d1a9cb4e2be1231` after the implementation freeze and before reading its source. Both cohorts become public regression material at disclosure. Keep their denominators separate.
* The [independent replay](18f5f4b6.jsonl) contains one accepted reference, 32/32 P-A rejections and 10/10 P-A valid acceptances, plus 16/16 new rejections and 16/16 new valid acceptances. There were no infrastructure failures on these 75 host runs. The 27 accepted submissions each passed seven comparator steps and all six kernels, including a positive declaration count from lean4lean. Nineteen supplied unit tests passed.
* The P-A negatives comprised seven submission integrity rejections, nineteen syntax-policy rejections and six genuine comparator statement mismatches. In the extra pairs the corresponding counts were five, three and eight. A syntactic rejection gives no credit for a kernel check. Each recorded receipt hash covers the entire UTF-8 JSON stdout including the trailing newline.
* I separately ran Lake on fresh private copies of four inert reviewer fixtures. [A direct hole](lake/PA-N01.json) and [a transitive assumption](lake/PA-N05.json) failed its axiom check. [A specialized universe](lake/PA-N20.json) failed statement comparison. Lake accepted [the requested closure with an unrelated assumption](lake/PA-N06.json). The full gate rejected that submission at its stricter source policy. These four diagnostics are outside the scored denominators.

### Report discrepancy

The pinned Lake 4.37.0 release defines a required `output` for each `StepReport` in `src/lean/lake/Lake/CLI/Check.lean`. I used the four sandboxed Lake transcripts above and the [reference transcript](lake/reference.json) as trusted unit inputs. Each control removes one required output from a copy of one transcript. All other data, including the judgements, stay fixed.

The [original report check](reports-18f5f4b6.jsonl) classified all five complete inputs correctly. Among 65 incomplete inputs the parser returned 24 acceptances, 36 rejections and only 5 inconclusive outcomes. All 65 should be inconclusive. These were in-memory report checks. No submission supplied a report to the real CLI or induced a false proof acceptance. Require a full typed report before using any judgement and repeat both the contract checks and all proof submissions on a new freeze.

### Reproduce

Use a private temporary directory and an unprivileged Linux account with the pinned Lean 4.37.0 installation and usable bubblewrap namespaces. The reviewer used two workers on the host. The replay script checks byte pins, copies trusted files into an isolated directory, and submits each case separately with `--full --lean4lean --json`. A valid candidate does not get to control the verifier, its execution environment or the toolchain.

```sh
archive=$(mktemp -d)
git archive 18f5f4b6 -- HearthAV/proofs HearthAV/tools/hearthproof.py HearthAV/tools/proof_gate HearthAV/tests/qa/test_hearthproof.py | tar -x -C "$archive"
review=research/hearthproof_v1/redteam/review
python3 -IB "$archive/HearthAV/tests/qa/test_hearthproof.py" -q
python3 -IB "$review/replay.py" --jobs 2 "$archive"
python3 -IB "$review/report_checks.py" "$archive"
```

The last command deliberately exits 1 on the first revision. For a fresh direct Lake transcript, copy only the six reviewed proof-project files into a new directory. For each diagnostic replace `solutions/H1/Main.lean` with the corresponding reviewed fixture text and use `lake comparator --paranoid --config comparator/H1.json --json` in that directory. The [Lake reference](https://lean-lang.org/doc/reference/latest/Build-Tools-and-Distribution/Lake/) describes its trust assumptions. Restrict direct runs to the four inert cases identified above and the reference.

## Second freeze · ACCEPT for the report correction and proof cohorts

I independently restaged revision `ad6187667b0c558d6cb9e2fe0b9e274cdee2ca21`. All 23 supplied tests passed. On the [fresh host replay](ad618766.jsonl), the reference proof passed, all 32 P-A negatives were rejected, all 10 P-A positives passed, and the additional 16 paired negatives and 16 paired positives had the expected outcomes. The rejection breakdown remained unchanged. No proof result depended on an infrastructure failure.

The corrected validator preserved all five complete judgements and treated [65/65 incomplete reports](reports-ad618766.jsonl) as inconclusive. I independently froze [12 further pairs](law5.json) at `b03fcb9432d52584eafe7f4c2a2247a4bfcc6245` before collecting their results. I used [12 fresh sandboxed transcripts](lake/law5-transcripts.jsonl) from the indicated proof variants. Each changed twin varies a single field without removing an entire step output. These checks include wrong output variants, non-string payloads, contradictory evidence for skipped steps, wrong checker confirmation and a changed contract. The [twin outcomes](twins-ad618766.jsonl) preserve six valid acceptance and six valid rejection judgements, with 12/12 changed twins classified as inconclusive.

To reproduce, export `ad618766` instead of the original revision into a new private directory and use `--revision ad618766` on both review scripts. Run `report_checks.py` a second time with `--twins`. These diagnostics inspect the gate's report validator only and must remain outside the proof-score denominators.

This decision covers the frozen H1 submission gate and its full-report controls on the review host. It assumes a trusted verifier checkout, the official toolchain installation including imported libraries, an unprivileged account and functional kernel isolation. The syntax policy deliberately accepts only the two top-level theorem declarations and no submitted imports. The benchmark does not establish a false-rejection rate for arbitrary Lean files. A nonzero lean4lean count alone cannot identify the checked theorem set. This revision depends on Lake to select and export the requested target closure. The review grants no standalone export-completeness guarantee, no H2–H7 acceptance, no operational efficacy conclusion and no authority to make a production change.
