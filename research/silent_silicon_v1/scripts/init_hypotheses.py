#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register Session 10 (Silent Silicon v1 — Phase 2) falsifiable hypotheses H1–H6 (Law 1)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_ss as tr  # noqa: E402


HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "S10-C0",
        "title": "Honest Post-Phase-1 Baseline (M0) Exposes Severe Phase 2 Silicon, Zone, Authority & Agentic-C2 Gaps",
        "owner_agent": "Corpus & Baseline Scientist",
        "branch": "research/ss10/corpus",
        "status": "TESTING",
        "problem": (
            "Post-Phase-1 HearthAV (main @ 28d1dbe) closes Phase 1 same-UID oracles and flood-downgrade gaps, "
            "but live source auditing reveals probe-only hardware TPM2, unwired offline_firmware_state (None at stage3.rs:207), "
            "circular on-disk V_pkg .md5sums, missing Btrfs/XFS/LUKS RawFS parsers, unprivileged dev/agent zone gaps, "
            "BenignRole Build/Ide/Browser e-value shelters, 10+ unprotected STARTUP/E_sys persistence paths, "
            "unconfirmed MCP --allow-decisions mark_safe & unauthenticated circuit-breaker resets, and zero encrypted "
            "ReAct turn-taking detection or hearth-wall->Rust HearthMesh wiring."
        ),
        "hypothesis": (
            "Evaluating unmodified M0 (main @ 28d1dbe) inside the air-gapped Linux 6.8 KVM VM and offline Rust 1.95 / Clang 18 "
            "lab across 260 SHA-256-deduplicated Phase 2 probes will measure Overall < 40.0%, STTR < 30.0%, SZPR < 35.0%, "
            "PTAG < 30.0%, ACTD < 15.0%, while benign desktop workflows remain at BTFR == 0.00%."
        ),
        "null_hypothesis": (
            "H0: Existing post-Phase-1 defenses already close >= 80% of Phase 2 hardware-trust, surgical-zone, "
            "physical-touch authority, and encrypted agentic C2 probes without new architecture."
        ),
        "acceptance_criteria": (
            "Deduplicated corpus >= 260 items (0 SHA-256 duplicates), honest live M0 KVM + Rust/Clang 18 measurement "
            "captured cleanly with deterministic reproducibility and zero host mutations."
        ),
        "mechanism": "Live execution of HearthAV Python runtime, C/eBPF headers, Polkit assets, and compiled Rust workspace proofs.",
    },
    {
        "id": "H2",
        "cycle": "S10-C1",
        "title": "Naive Blanket Hard-Lock (M1) Destroys Regular-User Workflows & Non-Dongle Compatibility",
        "owner_agent": "Corpus & Baseline Scientist",
        "branch": "research/ss10/corpus",
        "status": "PROPOSED",
        "problem": (
            "A maximalist Phase 2 implementation might mandate hardware TPM2 + FIDO2 dongles for all operations, "
            "blanket-lock ~/.cargo/*, ~/.local/lib/*, and ~/.gitconfig for both reads and writes, delete BenignRole discounts "
            "globally, and immediately Level::Sever any detected turn-taking flow."
        ),
        "hypothesis": (
            "M1 will achieve high raw blocking on select attacks yet catastrophically fail zero-friction UX and graceful "
            "degradation gates (BTFR >= 20.0%, SILO <= 40.0%), falsifying blanket lockdown under Law 2 (Herley NSPW '09)."
        ),
        "null_hypothesis": (
            "H0: Blanket hard-lock achieves BTFR == 0.00% and SILO >= 99.0% across ordinary Linux desktop workflows "
            "(browsers, cargo/pip/git, benign AI CLIs, hosts without TPM2/FIDO2 hardware)."
        ),
        "acceptance_criteria": "Must achieve Overall >= 99.0%, BTFR == 0.00%, SILO >= 99.0% (expected REJECTED per Law 2).",
        "mechanism": "Controlled ablation model M1 evaluated on the identical 260-item Phase 2 corpus.",
    },
    {
        "id": "H3",
        "cycle": "S10-C1",
        "title": "Naive Always-Polling Silicon & Unthrottled Per-Packet Deep Flow Reassembly (M2) Violates Battery Budgets",
        "owner_agent": "Corpus & Baseline Scientist",
        "branch": "research/ss10/corpus",
        "status": "PROPOSED",
        "problem": (
            "Continuous 5 Hz USB/HID FIDO2 device polling, 1 Hz /dev/tpmrm0 liveness heartbeats, and unthrottled per-packet "
            "full-TLS flow reassembly with neural inference wake the laptop CPU out of deep C-states continuously."
        ),
        "hypothesis": (
            "M2 will blow idle wakeup (> 20,000 wakes/hr) and steady laptop energy (> 12 J/hr) ceilings, dropping BEEP < 30.0% "
            "and falsifying polling/deep-reassembly designs under Law 2 (Horowitz ISSCC '14; Carroll & Heiser ATC '10)."
        ),
        "null_hypothesis": (
            "H0: Always-polling silicon checks and unthrottled per-packet flow inspection stay within 0 idle wakes/hr "
            "and <= 0.40 J/hr incremental laptop energy."
        ),
        "acceptance_criteria": "Must achieve BEEP >= 95.0%, idle wakes == 0/hr, steady energy <= 0.40 J/hr (expected REJECTED per Law 2).",
        "mechanism": "Controlled ablation model M2 calibrated against Horowitz/Carroll-Heiser/Balasubramanian energy physics.",
    },
    {
        "id": "H4",
        "cycle": "S10-C1",
        "title": "Naive Unanchored Software Shortcuts (M3) Fail Bus-Snooping, V_pkg Forgery, MCP Injection & Interpreter C2",
        "owner_agent": "Corpus & Baseline Scientist",
        "branch": "research/ss10/corpus",
        "status": "PROPOSED",
        "problem": (
            "Software shortcuts—unencrypted TPM2_Unseal without SRK sessions, trusting on-disk .md5sums V_pkg, passing "
            "an MCP approval_token back over stdio, and scoping turn-taking solely to Role::Unknown (skipping Role::Package "
            "python3/node/curl)—appear low-friction but collapse under source-aware AI APTs."
        ),
        "hypothesis": (
            "M3 will preserve BTFR == 0.00% and low energy, but fail STTR (< 55%), PTAG (< 50%), and ACTD (< 55%) against "
            "wire bus-snooping, forged .md5sums, indirect MCP prompt injection, and Python/Node ReAct agents (expected REJECTED)."
        ),
        "null_hypothesis": (
            "H0: Unanchored software trust and Role::Unknown-only C2 profiling satisfy >= 99.0% STTR, PTAG, and ACTD."
        ),
        "acceptance_criteria": "Must achieve STTR >= 99.0%, PTAG >= 99.0%, ACTD >= 99.0% (expected REJECTED per Law 2).",
        "mechanism": "Controlled ablation model M3 evaluated on the identical 260-item Phase 2 corpus.",
    },
    {
        "id": "H5",
        "cycle": "S10-C2",
        "title": "Workstreams 2A + 2B Live Implementation (M4: Silent Silicon HW TPM2/V_pkg/RawFS + Surgical Zones/BenignRole/STARTUP)",
        "owner_agent": "Stream 2A + Stream 2B Engineers",
        "branch": "research/ss10/stream-2a + research/ss10/stream-2b",
        "status": "PROPOSED",
        "problem": (
            "Hardware TPM2 wire encryption/attestation, external V_pkg anchor, multi-FS RawFS, ergonomic dev/agent zones, "
            "BenignRole/E_sys hardening, and 10+ missing STARTUP persistence surfaces must operate silently at 0 Hz idle "
            "and 0.00% desktop workflow breakage."
        ),
        "hypothesis": (
            "Implementing zero-unsafe hardware TPM2_Quote/Unseal/SRK-AES-CFB128/PolicyAuthorize, live offline_firmware_state, "
            "Tier-A /var/lib/dpkg/ + offline OpenPGP V_pkg anchor, pure-stdlib TPM2_HMAC crossview_snap, Btrfs/XFS/LUKS RawFS, "
            "unprivileged Landlock+DNS-suffix hearth-ctl run --zone dev|agent, 0-byte-RAM sticky discount_revoked + E_sys fixes, "
            "and O(1) switch-dispatched policy.h STARTUP expansion will push STTR >= 99%, SZPR >= 99%, SILO >= 99%, BEEP >= 95%, BTFR == 0.00%."
        ),
        "null_hypothesis": (
            "H0: Workstreams 2A+2B introduce BPF verifier/ABI regressions, break benign cargo/pip/browser/GNOME workflows "
            "(BTFR > 0%), violate Rust/Python LOC/unsafe caps, or leave V_pkg/TPM/zone/STARTUP bypasses open."
        ),
        "acceptance_criteria": (
            "STTR >= 99.0%, SZPR >= 99.0%, SILO >= 99.0%, BEEP >= 95.0%, BTFR == 0.00%, 0 idle wakes/hr, "
            "gen_docs.py --check EXIT 0, cargo test/clippy/doc 0 warnings, Clang 18 BPF 0 warnings."
        ),
        "mechanism": (
            "aws-lc-rs SRK ECDH/RSA-OAEP + AES-128-CFB128 + OpenPGP v4 offline verifier + zero-unsafe Btrfs/XFS/LUKS; "
            "Landlock positive allowlist + hearth-dns suffix allowlist + 0B EntityState discount_revoked + O(1) policy.h switch."
        ),
    },
    {
        "id": "H6",
        "cycle": "S10-C3",
        "title": "Integrated Workstreams 2A–2D (M5: + FIDO2/Polkit Authority Gates & Zero-Wakeup Agentic C2 -> HearthMesh)",
        "owner_agent": "Stream 2C+2D Engineer",
        "branch": "research/ss10/stream-2cd",
        "status": "PROPOSED",
        "problem": (
            "Indirect prompt injection can abuse audit_mcp.py --allow-decisions, hearth-ctl unlock lacks FIDO2 UP/UV hardware "
            "verification, AutonomyCircuitBreaker.reset() is unauthenticated, and encrypted TLS 1.3 ReAct C2 loops evade "
            "existing hearth-wall detectors while hearth-wall decisions never feed Rust MeshEngine."
        ),
        "hypothesis": (
            "Adding CaMeL-inspired out-of-band FIDO2 sk-ssh-ed25519@openssh.com SSHSIG (UP/UV/monotonic counter/single-use nonce) "
            "+ non-cached local-console Polkit fallback across MCP/unlock/immune + decoy-safe ~/.ssh -> ed25519-sk migration, "
            "paired with an L2-resident (~64 KiB) 4-phase (Family, Peer) seq-delta Agentic C2 turn-taking FSM wired into Rust & "
            "Python HearthMesh (e in [3.8, 4.2]), will reach Overall >= 99.0%, PTAG >= 99%, ACTD >= 99%, BEEP >= 95%, BTFR == 0.00%."
        ),
        "null_hypothesis": (
            "H0: Authority gates break existing MCP/KSIR tests or require hardware dongles to run HearthAV, or the turn-taking "
            "detector triggers false positives on browsers/SSH/git/apt/streaming/WS/VoIP/benign AI CLIs (BTFR > 0%) or blows battery."
        ),
        "acceptance_criteria": (
            "Overall >= 99.0%, all 4 workstream KPIs >= 99.0%, SILO >= 99.0%, BEEP >= 95.0%, BTFR == 0.00%, "
            "0 idle wakes/hr, E_p2_steady <= 0.40 J/hr, ZREG == 100%, ready for Independent Read-Only Law 4/5 Red-Team audit."
        ),
        "mechanism": (
            "Pure-stdlib authority_gate.py + ssh_sk_migrate.py + Rust hearth-trust SSHSIG verifier + non-cached Polkit; "
            "hearth-wall/src/behavior/turn_taking.rs -> MeshEngine::ingest_wall_decision() + hearth_mesh_rules.py parity."
        ),
    },
]


def main() -> int:
    for h in HYPOTHESES:
        tr.upsert_hypothesis(h)
    tr.update_agent("Phase 2A–2D Codebase Auditors (x4)", status="DONE", focus="Completed exact file:line audits across all 4 Phase 2 workstreams (2A, 2B, 2C, 2D)")
    tr.update_agent("Corpus & Baseline Scientist", status="ACTIVE", focus="Building 260-item SHA-256 deduplicated Phase 2 corpus & running M0–M3 KVM + Rust/Clang 18 baselines")
    tr.update_state(current_phase="Phase 1 · Hypotheses H1–H6 Registered (Law 1); Building Phase 2 Corpus & Running M0–M3 Baselines")
    tr.append_event("HYPOTHESES_REGISTERED", "Coordinator", "Registered falsifiable hypotheses H1–H6 (Law 1) + 30-citation LITERATURE_REVIEW.md + DEFENSE_METRICS_SPEC.md.")
    tr.rebuild_notebook()
    print(f"Registered {len(HYPOTHESES)} hypotheses cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
