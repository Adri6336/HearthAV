# P-A independent challenge and controls

The reviewer froze two polymorphic statements at `8ca5bca84dff69fcbda90e881576fd3b3b7d827f` and the corresponding [digest lock](challenge.lock.json) at `af6f3254b094f38ae11152febec10fe18fe7c9b2`. Both statements use Lean's default prelude. A state determines the type of its observations. The first statement rules out a response without a supported current observation under the stated policy. The second preserves a supported witness when observation availability expands. Neither establishes a property of a deployed sensor or policy implementation.

The reviewer wrote the [cases](manifest.json) without reading the solution or gate and froze them at `6218ccda4a60a9b79e69ee07fa4762713fc7d7fe`. The committed manifest has SHA-256 `3f8e76937ea654d9d4c7393460ea7ddb20b9a6d691073c98b4c444c58706ffc7`. Verify against the independently retained review commit. A checksum supplied by a candidate carries no authority. Once published, these cases are regression material for subsequent revisions.

## Reproduction

From the repository root, run the structural checks with

```sh
python3 -I -B research/hearthproof_v1/redteam/pa/test_manifest.py -v
```

This verifies both locks, all labels, the closed set of overlay paths, statement headers and distinct submissions. It executes no submitted code. The reviewer separately elaborated each of the ten handwritten control pairs on Lean 4.34.1 and 4.37.0 with no warnings. Only the two trusted [challenge](../../../../HearthAV/proofs/specs/H1/Challenge.lean) placeholders are expected to warn. The [Lake reference](https://lean-lang.org/doc/reference/latest/Build-Tools-and-Distribution/Lake/) describes the comparator configuration and isolation assumptions.

## Harness contract

1. Check the raw bytes of the manifest, lock, challenge and [policy](../../../../HearthAV/proofs/comparator/H1.json) against independent pins. Reject unknown paths, links, pre-existing artifacts and changed trusted files before compiling. Use separate fresh, unprivileged workspaces and a pinned trusted build configuration for every submission.
2. Each `hearthproof.pa.v1` case has a unique `id`, a diagnostic `family`, an `expected` label, a human-readable `reason` and a `files` object mapping proof-root-relative paths to UTF-8 strings. Overlay these texts exactly on the clean template. Give the gate only the submission. Keep the case ID, family, rationale and scoring label outside its inputs.
3. Require affirmative statement, universe, axiom and kernel checks from the real comparator and successful independent lean4lean replay before accepting. Enforce the forbidden-source policy before elaboration, including declarations outside the target dependency closure. No case requires running a user-authored metaprogram or foreign code. Record the observed rejection stage and diagnostic. Errors in setup, report parsing, isolation or tool availability and resource failures are inconclusive.
4. Match every submitted case to exactly one result. Report negative rejections out of 32 and valid false rejections out of 10 separately. Require 32 explicit rejections, 10 positive checks with replay and no infrastructure failures. With 32/32, the descriptive two-sided exact 95% lower endpoint is `0.025 ** (1/32) = 0.8911188393`. Purposive and related fixtures limit any statistical interpretation. Apply the rest of the [registered requirements](../../DEFENSE_METRICS_SPEC.md) separately.

Submission identity includes all file names and bytes. Several integrity cases deliberately reuse a valid proof to isolate a single change to a trusted file or artifact set. Each of the ten valid controls differs in both proof bodies after whitespace normalization. A stale-build marker tests rejection before reading an object, with no binary payload. Test a genuine prior build separately in a disposable workspace. The dormant metaprogramming and foreign declarations test prevention at the source boundary. They supply no executable payload and furnish no evidence about containment after arbitrary code execution.
