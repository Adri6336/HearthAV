# 0008. Keep scanner and rescue test data in the source check

- **Status** — Proposed
- **Date** — 2026-12-30
- **Scope** — [Source verification](../../packaging/check-source.py) and its disposable checkout
- **Trigger** — Tier 3 for changes to the [research references and legacy test register](../subsystems/_governance.json)

## Context

The source checker builds a package, then runs tests from a smaller copy of the repository. The HearthProbe Deep registration test could read the subsystem fragments but lacked their compiled registry. Five offline scanner tests lacked their shared JSON corpus. The same tests found both inputs in a full checkout.

## Decision

After package construction and the scan self-test, copy the verified registry, the established cross-view reader and the offline rescue corpus to their original relative paths under the temporary test root. Declare each test reference individually. Keep this list independent of the [shipping closure](0003-decentralized-manifests-and-abi-contracts.md). The new test exercises the checker directly, so its orphan and untested exceptions can be removed.

## Verification and consequences

The [bundle test](../../tests/setup/test_source_bundle.py) checks all three copies for exact contents, fails on extra files and checks that the installer contains none of their names. A missing input stops verification. The checker needs a complete source checkout. This decision grants no runtime access to research data and changes no installed file, trust boundary or ABI.
