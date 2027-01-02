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
| [0006](0006-hearthproof-verification-boundary.md) | Keep formal verification outside the endpoint | Accepted | CIRS T3 / build_release_qa | 2026-12-30 |
| [0007](0007-manual-http-call-evidence.md) | Retain HTTP call evidence in formatted manuals | Accepted | CIRS T3 / Regime-3 | 2026-12-30 |
| [0008](0008-source-check-fixtures.md) | Keep scanner and rescue test data in the source check | Accepted | CIRS T3 / build_release_qa | 2026-12-30 |
| [0009](0009-hearthshell-literal-scanning.md) | Scan literal shell text in spans | Accepted | CIRS T3 / bash_inspector | 2026-12-31 |
| [0010](0010-rust-function-span-bound.md) | Bound Rust function spans by the source line count | Accepted | CIRS T3 / build_release_qa | 2026-12-31 |
| [0011](0011-manager-mount-permission-gates.md) | Pin the desktop mount before service isolation | Accepted | CIRS T3 / legacy_kernel_confinement | 2026-12-31 |
| [0012](0012-documentation-warm-check.md) | Reuse path and shipment calculations within a documentation check | Accepted | CIRS T3 / build_release_qa | 2026-12-31 |
| [0013](0013-adjacent-single-quotes.md) | Preserve separate nodes for adjacent empty quoted parts | Accepted | CIRS T3 / bash_inspector | 2026-12-31 |
| [0014](0014-source-discovery.md) | Share source discovery during one documentation check | Accepted | CIRS T3 / build_release_qa | 2026-12-31 |
| [0015](0015-optional-edition-bytecode.md) | Bound the optional bytecode inventory | Accepted | CIRS T3 / integrity_substrate | 2026-12-31 |
| [0016](0016-evidence-for-live-response-and-recovery.md) | Require separate evidence for process control and file recovery | Accepted | CIRS T3 / monitoring_response / hearth_immune | 2027-01-01 |
| [0017](0017-desktop-observation-wire-contract.md) | Limit desktop Mesh observations to evidence about opaque tokens | Accepted | CIRS T3 / IPC / unified_core_bpf / monitoring_response | 2027-01-01 |
| [0018](0018-homefront-shield-wave1-hardening-and-deep-wiring.md) | Homefront Shield Wave 1 — P0 Bypass Closure, TCB Reclamation, Format-Physics Ransomware Defense & Live AI-Model Auditing | Accepted | CIRS T3 / Regime-3 / 8 subsystems | 2027-01-01 |
| [0019](0019-homefront-shield-wave2-ml-crossfile-and-kernel-storage.md) | Homefront Shield Wave 2 — Red-Team Closure, Pure-Monotonic Compact ML, Cross-File Archive Taint & Non-Evictable Kernel Storage | Accepted | CIRS T3 / Regime-3 / 7 subsystems | 2027-01-01 |
| [0020](0020-hsp1-epistemic-scientific-calibration-and-parity.md) | HSP-1 Epistemic Scientific Calibration, Ville Soundness, `.deb` FHS Symlink Policy & Regime-3 Parity Closure | Accepted | CIRS T3 / Regime-3 / HearthAudit v1 | 2027-01-01 |
| [0021](0021-wave3-realos-fp-calibration-and-raw-monotone-ml.md) | Wave-3 Real-OS False-Positive Calibration & Pure-Scale Monotone Prefix-Envelope ML | Accepted | CIRS T3 / Regime-3 / HearthAudit v1 | 2027-01-01 |
| [0022](0022-tier-a-privileged-tcb-security-audit-and-hardening.md) | Tier A Privileged & Bare-Metal TCB Security Audit and Hardening | Accepted | CIRS T3 / Tier A TCB / TRUST_BOUNDARIES / bpf_abi | 2027-01-01 |
| [0023](0023-tier-b-trust-anchor-and-boundary-hardening.md) | Tier B Trust-Anchor & Adversarial Input Boundary Hardening (Units 4, 5, 6) | Accepted | CIRS T3 / Regime-3 / Trust Boundaries | 2027-01-01 |
| [0024](0024-tier-c-runtime-installer-ui-and-tooling-audit.md) | Tier C Runtime Detection, Active Response, Installer, UI & Tooling Security Audit | Accepted | CIRS T3 / Tier C / ABI & Governance Ratchets | 2027-01-01 |
| [0025](0025-shell-source-paths.md) | Scan quoted shell source paths in one forward pass | Accepted | CIRS T3 / scanning_engines | 2027-01-01 |
| [0026](0026-cross-cutting-seams-security-and-parity-audit.md) | Cross-Cutting Seams Security, Contract, Parity & Boundary Audit | Accepted | CIRS T3 / Seams 1–4 / Regime-3 Parity / TCB Freeze | 2027-01-01 |
| [0027](0027-hdrap-v1-systemwide-deep-repairing-audit.md) | HDRAP-v1 Systemwide Deep Repairing Audit, Governance Drain & Consolidation | Accepted | CIRS T3 / Strata 0–3 / TCB Freeze / Ratchet Drain | 2027-01-01 |
| [0028](0028-package-headroom-and-templated-slice-identity-parity.md) | Package Headroom Release & Templated Systemd Slice Identity Parity | Accepted | CIRS T3 / Regime-3 / Packaging & Self-Identity | 2027-01-01 |
| [0029](0029-homefront-ai-defense-parity-and-zero-fp-closure.md) | Homefront AI-Adversary Defense, Regime-3 Parity & Zero-FP Closure | Accepted | CIRS T3 / Strata 0–3 / Regime-3 / TCB Freeze / Zero-FP | 2027-01-01 |
| [0030](0030-aegis-homefront-ai-adversary-defense.md) | Project Aegis Homefront — Autonomous AI-Adversary Defense, Stage 4B v2, Real-ISO/KVM Verification & Red-Team Closure | Accepted | CIRS T3 / Strata 0–3 / Regime-3 / KVM / Red-Team | 2027-01-02 |
| [0031](0031-unified-release-regression-closure.md) | Unified-Release Regression Closure (2 P1, 5 P2) | Accepted | CIRS T3 / Regime-3 / Zero-FP / Compat | 2027-01-02 |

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
