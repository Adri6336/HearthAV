# 0007. Retain HTTP call evidence in formatted manuals

- **Status** — Proposed
- **Date** — 2026-12-30
- **Scope** — Stage 2 of HearthProbe in Python and Rust. Extends [ADR-0005](0005-static-fp-parity-latency-and-deep-calibration.md) under [Regime 3](0002-polyglot-three-regime-parity-and-tcb-freeze.md).
- **Trigger** — CIRS Tier 3. Both Python modules exceed the 15% transitive reach threshold. ADR-0006 is reserved for the separate HearthProof work.

## Context

At `68b4324a` one case in [RV-A-05](../../tests/setup/test_v2_reverify_py.py) lost the existing credential and network signal. Stage 2 recognised both capabilities, yet a manual header allowed the scanner to suppress the result before considering the call. The Rust documentation path had the same early return. The regression affected both uncompressed and gzip input in [paired tests](../../tests/scanning/test_refinement_audit_regressions.py). Requiring the complete ordinary prose filter on manuals would treat many bare command names and API references as executable evidence.

## Decision

Preserve the structural manual checks. Before permitting either documentation exemption, check the existing bounded text for a supported HTTP call with a nonempty argument. Apply this veto consistently in [Python](../../src/scanning/hearthprobe_acg.py) and [Rust](../../core/crates/hearth-probe/src/stage2/mod.rs), including when another raw slice provided the call. Use the Python extractor's zero-to-four whitespace allowance before the opening parenthesis for Rust `requests` and `httpx` upload calls as well. Existing defensive Markdown example handling still precedes the primary text check.

A call alone contributes no new signal or score. Existing capability combinations decide whether a signal is present. The rule checks syntax only. It cannot establish execution, transfer or intent. Names and empty signatures in manuals retain their prior treatment. Scanner verdict thresholds, notification and quarantine policy, IPC and privileged code remain unchanged.

## Verification and trade-offs

- Run the original RV-A-05 test without changing its assertions. Run the new plain, gzip, standalone-call and two-view controls in both the [Python suite](../../tests/scanning/test_refinement_audit_regressions.py) and [Rust suite](../../core/crates/hearth-probe/src/lib.rs). Require the composed signal on every positive pair and no new detection on negative controls.
- Check for lost detections or new alerts in the existing refinement suite and a paired local documentation scan. Real manuals can contain complete calls next to sensitive examples. A resulting signal still requires contextual review. A clean comparison on a local sample gives no population guarantee.
- Regenerate ownership ledgers and run the contract, architecture and audit checks. Use the [development workflow](../../../DEVELOPMENT.md) before merging. Keep independent review and maintainer approval separate.
