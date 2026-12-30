# Reproduction and repository checks

30 December 2026 UTC · `codex/hearthproof-unified-c0-h1`

The acceptance decision covers the [pre-registered H1 criteria](DEFENSE_METRICS_SPEC.md). This is a research snapshot. The wider release checks below have separate outcomes.

## Recorded environments

- Host Linux 7.2.15-76070215-generic, x86-64, Python 3.10.12, unprivileged UID 1000. [Lean 4.37.0](https://github.com/leanprover/lean4/releases/tag/v4.37.0) was installed alongside the previous version. The example 4.34.1 installation lacked the bundled comparator needed here. The [toolchain lock](../../HearthAV/tools/proof_gate/h1.json) includes the official archive SHA-256, release program hashes and trusted project inputs.
- [Production baseline](../../HearthAV/docs/adr/0005-static-fp-parity-latency-and-deep-calibration.md) at `68b4324a`. [Before](benchmarks/before.json) was measured on a detached, clean tree. [After](benchmarks/after.json) was measured on committed `ecda48e3` after tool and ownership changes. Later ADR prose and research records do not enter the verifier. Both conditions used the same [100-sample method](benchmarks/audit_cost.py).
- KVM with two vCPUs, Linux 6.8.0-163-generic, Landlock ABI 4, UID 1000 and loopback only. The [kernel trial](benchmarks/kvm.json) specifies the exact image, submitted bytes and peak child RSS. Host and guest budgets are separate. The [H5a](replication/README.md) and [transfer](../unified_threat_detection_v1/README.md) reports document which measurements also used Phase-2 confinement.

## Verification boundaries and failed attempts

The guest lacked the namespaces needed by the trusted host comparator. The host kept the Lake sandbox enabled. Only the release checker, the generated exports and the minimal driver and manifest entered the H1 guest. The initial 1 GiB guest failed to create a checker thread, first under a 768 MiB address-space cap and again with a 4 GiB cap. A reference-only diagnostic reproduced that failure with larger address-space caps in the same small guest. A 4 GiB guest with a 4 GiB process cap completed the reference and both full trials. Peak child RSS was 51,712 KiB in each retained boot. The setup failures earned no rejection credit.

The guest reproduced raw successful exits for an empty stream and a valid prefix, reporting zero and eight declarations. The host inventory excluded both from acceptance. The independent reviewer separately evaluated [twelve incomplete copies](redteam/review/exports-683e7873.jsonl) and the [malformed comparator reports](redteam/review/README.md). These checks belong to different denominators from proof submissions. KVM replay repeats a pinned kernel on the same exports. It supplies a second environment, without supplying an independent compiler or a second specification.

## Repository validation

| Check | Result |
| --- | --- |
| Verifier QA | 31 deterministic tests passed. The real gate accepted both reference theorems and replayed 456 declarations. A separate repeat reproduced the complete 42-case public score file byte for byte. |
| Independent review | 75/75 expected dispositions. The [initial REVISE](redteam/review/README.md#first-freeze--revise) and both follow-ups remain available. |
| Research suites | 4 manifest, 4 replication, 3 policy, 3 certificate and 19 Unified tests. The [offline checker](scripts/verify_evidence.py) requires Git history, Python and a C compiler. |
| Governance | Tier 3 for manifest registration. The architecture veto, Red-Team invariant compiler, contract checks with C, generated ledgers and S0 all passed. The context command operates on runtime modules and crates, so it was applied to the measured mesh modules and `hearth-fusion`. |
| Audit | The privileged total stayed at 147,461. The five-edition manifest SHA-256 remained `6c2789c2b583e05a6a2db71532e0e7b67cfbe69d20861eb03a64053e6b9e99ff`. S0 measured 7 of 72. No uncertainty lock was lifted. |
| Focused Python | All 60 tests in the documentation, source-bundle and inspection selection passed. |
| Rust | 489 passed, 7 ignored. Strict rustdoc passed for all 24 members. The C0 campaigns retained Rust 1.94.0. The full workspace used an isolated, checksum-verified [Rust 1.95.0](https://blog.rust-lang.org/2026/04/16/Rust-1.95.0/) because locked dependencies required it. Two resolver tests initially lacked socket access in the command sandbox and passed in the full host run. |
| Notebook viewer | Both studies, all 17 cards and six pages rendered on a disposable Xvfb display. |

## Source-package check

`python3 -B HearthAV/packaging/check-source.py <ClamAV-headers>` stopped in [the native test](../../HearthAV/tests/native/test_engine.c#L29) on both the research branch and untouched `68b4324a`. Header and library version 1.5.5 were used. The only mismatching prefix in a separate temporary formatting diagnostic was the pattern case with `CL_VIRUS` and `CL_VERDICT_POTENTIALLY_UNWANTED`. The test expects `ERR` and the formatter returns `REVIEW Inert.Test`. This diagnostic did not replace the original failed run.

The [normalization](../../HearthAV/native/scanner/engine.c#L318) dates to `1261bcdf` and predates the scanner refinement. Confirm the intended incomplete-pattern and review semantics in a separate scanner change. Keep the native assertion visible until that decision. No installed scanner, definition database, release package or signed artifact was modified.
