# 0006 · Keep formal verification outside the endpoint

- **Status** — Accepted
- **Date** — 2026-12-30 UTC
- **Scope** — `build_release_qa` at stratum 3, HearthProof H1 and both C0 study registrations
- **Trigger** — Tier 3 changes to [subsystem ownership](../subsystems/build_release_qa.json) and the [research register](../subsystems/_governance.json)

## Context

A proof can establish a weaker claim than the one a reviewer intended. Even a correct proof of an abstract statement leaves the correspondence to a running detector untested. The [HearthAudit decision](0004-hearthaudit-v1-epistemic-auditing.md) also reserves several measurements for external evidence. A proof receipt cannot settle those questions.

## Decision

Keep [the proof project](../../proofs/lakefile.toml) in build and QA. Run the [verifier](../../tools/hearthproof.py) and its [lock](../../tools/proof_gate/h1.json) from a trusted revision. Accept a separate candidate directory as untrusted input. The reviewer owns the [challenge](../../proofs/specs/H1/Challenge.lean), the [comparator configuration](../../proofs/comparator/H1.json) and their history. Only the two named solution theorems may vary. A new obligation requires another reviewed lock and evaluation.

Check the entire input tree before building a fresh copy. Parse syntax in isolation. Require a sandboxed comparator, statement and axiom checks, and all six kernel reports, including lean4lean. A missing dependency, timeout or malformed report makes verification inconclusive. A concrete violation rejects the candidate. Both stop acceptance.

The verifier trusts the host, system libraries, sandbox, trusted checkout and installed, reviewed Lean release, including its standard library. Hash checks on the release programs and shared libraries provide a drift check. The separate guest replay of exported declarations exercises the kernel in a second environment. The export remains part of the measurement chain.

Keep evidence levels distinct. **V0** records finite observations, including the H1 challenge results. **V1** requires exhaustive model checking under explicit finite bounds. **V2** requires a deductive specification plus at least a million differential inputs and a justified numerical envelope where applicable. **V3** requires a machine-checked link from the implementation to its specification. An abstract theorem on its own gives no endpoint code a higher verification level. The privileged-kernel growth budget for this change is zero lines against `68b4324a`.

## Consequences

- No proof dependency enters a shipping manifest, privileged service, scanner or IPC implementation. No proof result changes an audit score, local response or external evidence lock.
- The two logical implications concern assumed witnesses. Connecting either to a sensor requires separate evidence and a later decision. The [existing IPC divergence](../../contracts/ipc_protocols.json) stays open for an independently reviewed repair.
- This branch adds an opt-in gate. Normal builds and low-tier changes have no new Lean prerequisite. Replays require Linux x86-64, the pinned toolchain and functioning isolation.
- [Gate tests](../../tests/qa/test_hearthproof.py), the registered study (`research/hearthproof_v1/DEFENSE_METRICS_SPEC.md` on branch `codex/research-baselines-parser`) and the [development workflow](../../../DEVELOPMENT.md) define the checks. Scope ends at the two C0 studies and the H1 gate.
