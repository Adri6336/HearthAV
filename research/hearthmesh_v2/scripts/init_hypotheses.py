#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register Session 14 (HearthMesh v2) falsifiable hypotheses H1-H14 (Law 1)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_hm2 as tr  # noqa: E402

HYPOTHESES = [
    {
        "id": "H1", "cycle": "S14-C0", "owner_agent": "Corpus & Metrics Scientist", "branch": "research/hm2/corpus",
        "title": "Current live HearthMesh v1 (M0) leaves >= 50% of Proposal v2 threat & battery surface uncovered",
        "status": "PROPOSED",
        "problem": "Empirical audit found 13 live gaps: unwired Plane::Intent/Inode/Spawn/XDP/IoUring, 8-22s battery cue delay, ~5,400 idle wakes/hr, cue.* echo, core_alerts cue.deep_probe drop, Battery DeepProbe dead-zone, 2 power bugs, and 2 failing Rust tests (880 != 864).",
        "hypothesis": "Measuring unmodified M0 against the 10 moved-goalpost KPIs will expose SWARM_CONF_R < 50%, FLASH_TTD_MS > 5000 ms, IDLE_WAKES_HR >= 3600/hr, and Overall_v2 < 65%.",
        "null_hypothesis": "M0 already achieves >= 90% across Session 14 KPIs without architectural changes.",
        "acceptance_criteria": "Honest KVM baseline measurement recorded before any production edits (Law 1).",
    },
    {
        "id": "H2", "cycle": "S14-C0", "owner_agent": "Corpus & Metrics Scientist", "branch": "research/hm2/corpus",
        "title": "Naive eager always-on polling EDR (M1) violates battery, wakeup & benign-twin disruption limits",
        "status": "PROPOSED",
        "problem": "Some AVs attempt fast detection by polling every process/socket/file continuously at 1 Hz.",
        "hypothesis": "M1 cuts TTD but causes >= 3,600 idle wakes/hr, high energy drain (> 25 J/hr), and >= 20% benign-twin disruption (REJECTED as viable architecture).",
        "null_hypothesis": "Naive 1 Hz eager polling satisfies IDLE_WAKES_HR <= 360 and BTFR == 0.00%.",
        "acceptance_criteria": "Quantified empirical M1 energy reference & rejection under Law 2.",
    },
    {
        "id": "H3", "cycle": "S14-C0", "owner_agent": "Corpus & Metrics Scientist", "branch": "research/hm2/corpus",
        "title": "Naive unattenuated PID-union + additive bonus fusion (M2) violates Ville validity & causes build-swarm FPs",
        "status": "PROPOSED",
        "problem": "Summing alerts across child PIDs without per-PID caps or convex e-process mixtures triggers false positives on cargo/pytest swarms and breaks Ville's inequality.",
        "hypothesis": "M2 violates Ville Type-I error bound (> 5% at tau=20) and incurs > 15% BTFR on benign multi-PID build swarms (REJECTED).",
        "null_hypothesis": "Additive cross-PID union preserves Ville validity and 0.00% BTFR.",
        "acceptance_criteria": "Quantified 10,000-trial H0 violation & BTFR failure under Law 2.",
    },
    {
        "id": "H4", "cycle": "S14-C1", "owner_agent": "Stream B (Python/Desktop/Shipping)", "branch": "research/hm2/stream-b",
        "title": "Phase 0/A modular split & bug fixes eliminate alerts-v3 drop, cue.* echo, and power-mode freeze",
        "status": "PROPOSED",
        "problem": "hearth_mesh.py=1,998 LOC, core_alerts.py omits cue.deep_probe, dispatch fabricates e=3.2 echoes, monitor.py:1409 short-circuits, service.rs:1528 hardcodes Battery, 2 Rust tests fail (880!=864).",
        "hypothesis": "Extracting hearth_mesh_bridge.py + hearthd/mesh_orch.rs + fixing all 5 live bugs restores clean builds, 0 echo fabrication, dynamic AC/Battery switching, and alerts-v3 acceptance.",
        "null_hypothesis": "Fixes break backward compatibility, introduce import cycles, or exceed LOC budgets.",
        "acceptance_criteria": "gen_docs.py --check EXIT 0, 0 cycles, cargo test clean, unit tests 100% pass.",
    },
    {
        "id": "H5", "cycle": "S14-C1", "owner_agent": "Stream A & B", "branch": "research/hearthmesh-v2",
        "title": "CTEG-2 SessionCluster (64+64 slots, per-PID cap, taint gamma=0.90) detects multi-PID AI-APT swarms at 0% build FP",
        "status": "PROPOSED",
        "problem": "Autonomous agents split recon/cred/persist/exfil across 4-10 short-lived child processes so no single PID crosses R3.",
        "hypothesis": "Salient-tactic-only, cause-deduplicated, per-PID-capped SessionCluster detects >= 98% of swarm APTs with 0.00% FP on 12-child cargo/pytest/IDE swarms within <= 32 KiB extra RAM.",
        "null_hypothesis": "SessionCluster either misses 4+ PID swarms or false-alarms on multi-PID benign build/IDE workloads.",
        "acceptance_criteria": "100% swarm recall, 0.00% build/IDE BTFR, Rust fixed RAM <= 640 KiB.",
    },
    {
        "id": "H6", "cycle": "S14-C1", "owner_agent": "Stream A & B", "branch": "research/hearthmesh-v2",
        "title": "OP-eFuse v2 directional betting e-detector + convex subset mixture restores exact Ville validity & causal ordering",
        "status": "PROPOSED",
        "problem": "v1 additive bonuses break Ville's inequality and ignore causal kill-chain order (Credential -> ExfilC2 vs ExfilC2 -> Credential).",
        "hypothesis": "Convex subset mixture (0.70 prod + 6*0.04 pairs + 0.04 avg + 0.02 null) + beta_fwd=0.30/beta_rev=0.08 satisfies empirical Ville Type-I error <= alpha over 10,000 H0 trials, ranks fwd > rev, and keeps anchor calibrator strictly in [0.85, 1.15] frozen on learning_frozen.",
        "null_hypothesis": "Convex mixture violates Ville bound under H0, drops recall on Session 7 H13*, or allows poisoned drift while frozen.",
        "acceptance_criteria": "MARTINGALE_VALIDITY = 100%, Session 7 H13* 100% zero regression.",
    },
    {
        "id": "H7", "cycle": "S14-C1", "owner_agent": "Stream A & B", "branch": "research/hearthmesh-v2",
        "title": "EVSI-Cue v2 with real (epistemic_u, delta_u_exp, dissonance) closes Battery DeepProbe dead-zone & AC low-u waste",
        "status": "PROPOSED",
        "problem": "Hardcoded (0.8, 0.8) forces e > 6.13 on Adaptive Battery (impossible for e < 5.0 grey zone!) while firing on low-u benign files on AC.",
        "hypothesis": "Decision-boundary EVSI + smooth thermal/SoC/C0-piggyback lambda fires on grey-zone/ML/chameleon files (u>=0.60) on Adaptive Battery while skipping u<=0.10 benign files on AC and redundant cues on decided entities.",
        "null_hypothesis": "EVSI misses grey-zone Battery files or fires excessively on low-u AC files.",
        "acceptance_criteria": "EVSI_DEEP_EFF >= 95%, closed-loop bounded DeepProbeWorker feeds e_deep/(b,d,u) back cleanly.",
    },
    {
        "id": "H8", "cycle": "S14-C1", "owner_agent": "Stream A & B", "branch": "research/hearthmesh-v2",
        "title": "Push-wake cue lane + eBPF BPF_RB_NO_WAKEUP batching cut idle wakeups >15x AND flash-and-vanish TTD >400x",
        "status": "PROPOSED",
        "problem": "1s/2s poll floors + flags=0 ringbuf outputs cause ~5,400 idle wakes/hr while battery sample_processes takes 8-22s.",
        "hypothesis": "BPF_RB_NO_WAKEUP watermark batching (16 KiB/25ms) + BPF_RB_FORCE_WAKEUP priority + 15s/30s idle poll relaxation + <1ms push-wake calling inspect_cued_now(pid) achieve <= 360 wakes/hr and <= 20 ms TTD.",
        "null_hypothesis": "Coalescing delays security threats > 20 ms or idle wakeups remain > 360/hr.",
        "acceptance_criteria": "IDLE_WAKES_HR <= 360/hr, FLASH_TTD_MS <= 20 ms, Clang 18 BPF build clean.",
    },
    {
        "id": "H9", "cycle": "S14-C1", "owner_agent": "Stream A & B", "branch": "research/hearthmesh-v2",
        "title": "Pillar 5 R3/R4 'Cut the Fuse' & all 6 live causal bridges neutralize machine-speed AI APTs reversibly",
        "status": "PROPOSED",
        "problem": "quarantine_lineage_map has 0 live callers in hearthd, WallEgressHold only fires on Plane::Immune, desktop R3/R4 never calls HearthImmune, and 4 causal bridges are dark.",
        "hypothesis": "Wiring Plane::Intent, (dev,ino), Spawn, run_wall_xdp InboundSrv, IoUring, and R3/R4 quarantine_lineage + WallEgressHold + HearthImmune achieves 100% CUT_FUSE_ORCH with safe reversible thaw & E_sys immunity.",
        "null_hypothesis": "Kernel cut disrupts E_sys/Shadow mode or fails to trigger on corroborated R3/R4.",
        "acceptance_criteria": "CUT_FUSE_ORCH = 100%, 0 E_sys lockouts, Shadow/Off emit zero R3+/quarantine.",
    },
    {
        "id": "H10", "cycle": "S14-C1", "owner_agent": "Stream A & B", "branch": "research/hearthmesh-v2",
        "title": "Confused-Deputy Capability-Envelope Revocation catches prompt-injected AI agents with 0% normal IDE FP",
        "status": "PROPOSED",
        "problem": "Prompt-injected Ide/Build/Browser agents read ~/.ssh/~/.aws and exfiltrate over trusted LLM/HTTPS turn-taking channels while keeping BenignRole discounts.",
        "hypothesis": "Revoking BenignRole discount immediately on out_of_envelope / Credential+agentic_turn_taking / memfd / unprivileged io_uring escalates hijacked agents to R2+ while normal workspace coding stays at 0.00% BTFR.",
        "null_hypothesis": "Normal developer IDE/git/SSH workflows trigger false R3+ disruption or injected agents slip under discount.",
        "acceptance_criteria": "100% confused-deputy detection, 0.00% benign IDE/git twin disruption.",
    },
    {
        "id": "H11", "cycle": "S14-C1", "owner_agent": "Stream A & B", "branch": "research/hearthmesh-v2",
        "title": "CLOCK_BOOTTIME unification + zero-PII HMAC-SHA256 checkpoint preserve 24h drips across suspend & reboot",
        "status": "PROPOSED",
        "problem": "Volatile RAM loses latched slow-drip state across reboot and CLOCK_MONOTONIC freezes during laptop suspend.",
        "hypothesis": "Unifying Mesh clocks on CLOCK_BOOTTIME + <= 32 KiB zero-PII HMAC-SHA256 checkpoint detects suspend/reboot-spanning APTs while failing closed on tamper, truncation, version downgrade, and symlinks.",
        "null_hypothesis": "Checkpoints exceed 32 KiB, leak PII, accept tampered/stale bytes, or lose slow-drip state across reboot.",
        "acceptance_criteria": "100% reboot-drip recall, 100% tamper/symlink rejection, 0 PII canaries, <= 32 KiB.",
    },
    {
        "id": "H12", "cycle": "S14-C2", "owner_agent": "Stream A & B", "branch": "research/hearthmesh-v2",
        "title": "100% Rust<->Python exact EQ parity, native p99 <= 10 us, and zero Session 7 regression",
        "status": "PROPOSED",
        "problem": "Parity drift between daemon Rust core and desktop Python mirror causes split-brain verdicts.",
        "hypothesis": "Native compiled Rust & Python pass 100% exact EQ parity across all corpus scenarios, p99 <= 10 us, fixed RAM <= 640 KiB, and 100% Session 7 H13* regression.",
        "null_hypothesis": "Any scenario diverges between Rust and Python, p99 > 10 us, or RAM > 640 KiB.",
        "acceptance_criteria": "PARITY_FRLA = 100%, p99 <= 10 us, fixed_memory_bytes <= 655,360 B.",
    },
    {
        "id": "H13", "cycle": "S14-C3", "owner_agent": "Independent Red-Team Auditor", "branch": "research/hm2/redteam",
        "title": "Independent Read-Only Red-Team Law 4 Wargame (36+ disjoint probes) uncovers any latent bypass/parity defect",
        "status": "PROPOSED",
        "problem": "Authors cannot validate their own security (Law 4).",
        "hypothesis": "Read-only auditor with 0 SHA-256 overlap across dev + Session 7 corpora stress-tests every v2 surface and delivers honest ACCEPT/REVISE/REJECT.",
        "null_hypothesis": "Audit finds unmitigated critical flaws or lacks SHA-256 disjointness proof.",
        "acceptance_criteria": "0 overlap, empty git status HearthAV/, explicit Law 4 verdict.",
    },
    {
        "id": "H14", "cycle": "S14-C4", "owner_agent": "Independent Red-Team Auditor", "branch": "research/hm2/redteam",
        "title": "Law 5 unseen generalization audit yields unconditional ACCEPT after Blue-Team root-cause hardening",
        "status": "PROPOSED",
        "problem": "Point fixes can mask deeper systemic classes (Law 5).",
        "hypothesis": "After remediating any Round 1 findings, 12+ brand-new unseen generalization probes pass 100% with 0% twin FPR and 100% Rust<->Python parity.",
        "null_hypothesis": "Any unseen generalization probe breaks security, safety, or parity invariants.",
        "acceptance_criteria": "UNCONDITIONAL ACCEPT across Round 1 + Round 2+ disjoint probes.",
    },
]


def main() -> int:
    for h in HYPOTHESES:
        tr.upsert_hypothesis(h)
    tr.append_event("HYPOTHESES", "Coordinator", f"Registered {len(HYPOTHESES)} falsifiable hypotheses (H1-H14)")
    print(f"Registered {len(HYPOTHESES)} hypotheses in {tr.HYPOTHESES_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
