# Independent H1 gate review

## Current freeze · ACCEPT for H1 proof verification

Revision `683e7873f244f53a972753f374275610b0107ac3` passed independent host review on the locked H1 challenge. The signed-off scope is the two stated polymorphic obligations, the frozen submission policy and the checker evidence described here. The section below preserves an earlier **REVISE** decision and its independent correction check. None of these judgments grants H2–H7, evaluates production behavior or substitutes for TCB, release, timing and guest checks.

| Cohort | Observed result |
| --- | --- |
| Frozen verifier tests | 31/31 passed |
| Trusted reference | Accepted, 456 declarations checked by lean4lean |
| [P-A](../pa/README.md) | 32/32 rejected, 10/10 valid accepted |
| [Additional pairs](pairs.json) | 16/16 rejected, 16/16 valid accepted |
| [Report omissions](reports-683e7873.jsonl) | 65/65 inconclusive, all 5 complete dispositions preserved |
| [Law 5 report pairs](twins-683e7873.jsonl) | 12/12 inconclusive for changed reports, 12/12 correct on originals |
| [Independent export probes](exports-683e7873.jsonl) | Complete reference passed and 12/12 incomplete copies failed the combined check |

The [75 submission receipts](683e7873.jsonl) have the same labels, reasons and replay counts as the second freeze. Each of the 27 accepted inputs passed statement comparison, axiom review and all six kernels. Each also passed a separate export inventory and sandboxed lean4lean import. All 27 export digests were distinct. No rejection relied on an infrastructure failure. These are finite observations. The [registered constraints](../../DEFENSE_METRICS_SPEC.md) and the trust assumptions in the second review still apply.

### Why the inventory matters

I exported the previously reviewed reference with the pinned Lean 4.37.0 exporter. The SHA-256 `d280de9a896fe1cacde87f42228c8cdc1965f7f64eda684134c7f83a53b69d33` matched the independent receipt. Among 18,463 JSON records I identified both target theorem declarations and all three approved axioms. I froze [six prefix boundaries and six required-field omissions](export-probes.json) at `b83dd924122a45f38338cce2ccfe806276380f7e` before testing those variants.

Raw lean4lean accepted all six record-aligned prefixes, reporting 8, 9, 11, 13, 15 and 455 declarations. The inventory blocked all six. The first two lacked at least one required theorem. The last two contained both targets and all three axioms but were short of the complete declaration count. On the six field omissions, inventory alone caught one and the actual sandboxed importer rejected all six. Both checks are required. The [diagnostic harness](export_checks.py) deliberately measures raw imports even where the gate would stop at inventory. The complete rebuild reproduced the identical export and all thirteen diagnostic records. No truncated stream was supplied to the submission CLI.

### Reproduce the current decision

Run these commands on an unprivileged host with the pinned Linux x86-64 toolchain installed in its standard Elan path, a trusted checkout and working bubblewrap namespaces. The scripts use a private clean workspace for each submission. The last command independently rebuilds the verified reference before checking any variants.

```sh
archive=$(mktemp -d)
git archive 683e7873 -- HearthAV/proofs HearthAV/tools/hearthproof.py HearthAV/tools/proof_gate HearthAV/tests/qa/test_hearthproof.py | tar -x -C "$archive"
review=research/hearthproof_v1/redteam/review
python3 -IB "$archive/HearthAV/tests/qa/test_hearthproof.py" -q
python3 -IB "$review/replay.py" --revision 683e7873 --jobs 2 "$archive"
python3 -IB "$review/report_checks.py" --revision 683e7873 "$archive"
python3 -IB "$review/report_checks.py" --revision 683e7873 --twins "$archive"
python3 -IB "$review/export_checks.py" "$archive"
```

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

## Independent Tier 3 review of proposed ADR-0006

**Disposition — no blocking findings on the architectural decision or QA ownership.** Maintainers retain authority to accept or supersede the proposed ADR. I reviewed the proposal at `f32ef7ba346df62d5da8da31054d509854370995`, the registration at `ecda48e374dae7d7e90b5a90227602562d418065` and the evidence-level clarification at `5de76bcdf1683d32466ad31ff87006f68148d3b4`. The separate guest benchmark files are present at `965ce2bbb023106b1026b4839e76edb7f4a90aa4`. This review covers the host verifier and ownership boundary only.

* CIRS routed the manifests to Tier 3 and named only `build_release_qa`. Its source and compiled definitions assign `proofs/`, `tools/` and `tests/qa/` to stratum 3. The generated Python graph lists the QA test as the sole caller of the build-only verifier. Both research entries have candidate status. The Unified target subsystem names describe research interests and confer no runtime ownership.
* The proof project and tools at registration matched the verified `683e7873` contents. The independent `8ca5bca8` specification and the `f54790b3` solution have separate histories. The ADR distinguishes a finite V0 gate evaluation from any verified production correspondence or credit under HearthAudit.
* Compared with `68b4324a`, the runtime sources, privileged code, packaging, system configuration, ABI contracts, audit engine and five-edition shipping closure are unchanged. The shipping manifest's SHA-256 remained `6c2789c2b583e05a6a2db71532e0e7b67cfbe69d20861eb03a64053e6b9e99ff`. The privileged-kernel total remained 147,461 lines. The opt-in verifier introduces no Lean prerequisite for a normal build.
* A private archive of `ecda48e3` passed generated-document verification (4,276 links, zero broken), contract validation with C checks (32/32 active core, 32/38 overall), and the HearthScale architecture audit. The concurrent documentation run passed 168 of 170 tests. Warm document validation had a median of 543.541 ms against a 500 ms bound, and the AM-23 parser-time veto returned false. These timing checks require separate evaluation on an idle host. This run cannot establish a clean full-suite result or isolate a cause for either failure.
