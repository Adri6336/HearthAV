# HearthAV Architecture Decision Records (ADRs)

This directory stores concise, immutable Architecture Decision Records (ADRs) documenting major structural, trust-boundary, ABI, and governance decisions in HearthAV. Active invariants are always verified against live code and auto-generated ledgers in [ARCHITECTURE_INDEX.md](../generated/ARCHITECTURE_INDEX.md).

## Index

| ID | Title | Status | Pillars | Date |
| :-: | :--- | :---: | :---: | :--- |
| [0000](0000-template.md) | ADR Template | Template | — | 2026-12-27 |
| [0001](0001-hearthscale-12-unit-4-stratum-dag.md) | HearthScale 12-Unit 4-Stratum Acyclic DAG (`H5c`) | Accepted | `O1` / `A1` | 2026-12-27 |
| [0002](0002-polyglot-three-regime-parity-and-tcb-freeze.md) | Polyglot Three-Regime Parity, TCB Freeze & Legacy BPF Sunset | Accepted | `O3` / `O4` | 2026-12-27 |
| [0003](0003-decentralized-manifests-and-abi-contracts.md) | Decentralized Subsystem Manifests, Static Shipping Closure & ABI Contracts | Accepted | `A2` / `A3` | 2026-12-27 |
| [0004](0004-hearthaudit-v1-epistemic-auditing.md) | HearthAudit v1 Epistemic Auditing, SAV-Audit Ledger & Zero-TCB Runner | Accepted | `D1–D12` / `H1–H12` | 2026-12-28 |
| [0005](0005-static-fp-parity-latency-and-deep-calibration.md) | Static False-Positive Reduction, Py↔Rs Parity, Latency Bounds & Deep/Runtime Calibration | Accepted | CIRS T3 / Regime-3 | 2026-12-29 |
| [0006](0006-hearthproof-verification-boundary.md) | Keep formal verification outside the endpoint | Proposed | CIRS T3 / build_release_qa | 2026-12-30 |
| [0007](0007-manual-http-call-evidence.md) | Retain HTTP call evidence in formatted manuals | Proposed | CIRS T3 / Regime-3 | 2026-12-30 |
| [0008](0008-source-check-fixtures.md) | Keep scanner and rescue test data in the source check | Proposed | CIRS T3 / build_release_qa | 2026-12-30 |
| [0009](0009-hearthshell-literal-scanning.md) | Scan literal shell text in spans | Proposed | CIRS T3 / bash_inspector | 2026-12-31 |
| [0010](0010-rust-function-span-bound.md) | Bound Rust function spans by the source line count | Proposed | CIRS T3 / build_release_qa | 2026-12-31 |
| [0011](0011-manager-mount-permission-gates.md) | Pin the desktop mount before service isolation | Proposed | CIRS T3 / legacy_kernel_confinement | 2026-12-31 |
| [0012](0012-documentation-warm-check.md) | Reuse path and shipment calculations within a documentation check | Proposed | CIRS T3 / build_release_qa | 2026-12-31 |
| [0013](0013-adjacent-single-quotes.md) | Preserve separate nodes for adjacent empty quoted parts | Proposed | CIRS T3 / bash_inspector | 2026-12-31 |
| [0014](0014-source-discovery.md) | Share source discovery during one documentation check | Proposed | CIRS T3 / build_release_qa | 2026-12-31 |
| [0015](0015-optional-edition-bytecode.md) | Bound the optional bytecode inventory | Proposed | CIRS T3 / integrity_substrate | 2026-12-31 |

## Mandatory ADR Triggers (Pillar `O2`)

Author a new numbered ADR (`NNNN-short-kebab-title.md`) before merging any change that meets **one or more** of the following triggers:

1. **CIRS Tier 3 change** reported by `python3 HearthAV/tools/hearthscale.py route` (touches `core/bpf/`, `confinement/`, `native/`, `contracts/`, `docs/subsystems/*.json`, `subsystems.json`, `shipping_manifest.json`, `guard.py`, `hearth_abi.h`, `hearthshell_sandbox_worker.py`, or any Python module with `>= 15%` transitive blast radius).
2. **Cross-cutting change spanning `>= 3` subsystems** in the 12-unit DAG.
3. **New or modified privilege boundary, systemd capability set, Polkit action, or AppArmor profile** (affecting [TRUST_BOUNDARIES.md](../generated/TRUST_BOUNDARIES.md)).
4. **New dual-language implementation or cross-language wire ABI/IPC schema change** (affecting [ABI_IPC_BPF_LEDGER.md](../generated/ABI_IPC_BPF_LEDGER.md) or `HearthAV/contracts/*.json`).
5. **Exception to, or raising of, any architecture or ratchet budget** in [_governance.json](../subsystems/_governance.json).

## Naming & Lifecycle Rules

- Use sequential four-digit IDs (`0004-...md`, `0005-...md`, ...).
- Keep ADRs immutable once accepted; supersede an earlier decision with a new ADR referencing the old one.
- Every local Markdown link in `HearthAV/docs/adr/` is checked automatically by `python3 HearthAV/tools/gen_docs.py --check`.
- Register operating workflows and verification commands in [DEVELOPMENT.md](../../../DEVELOPMENT.md) rather than duplicating prose inside ADRs.
