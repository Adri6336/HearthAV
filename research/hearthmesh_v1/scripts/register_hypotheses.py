#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register falsifiable Session 7 hypotheses H1-H8 (Law 1) before architecture code."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_mesh as tracker


HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "S7-C0",
        "status": "PROPOSED",
        "owner_agent": "Cross-Plane Corpus & Energy Scientist",
        "branch": "research/hearthmesh-v1",
        "title": "Quantify Uncoupled 8-Subsystem Silo Baseline (M0) in Air-Gapped KVM VM",
        "problem": (
            "HearthAV's 8 individually hardened subsystems currently operate largely as one-way alert sinks "
            "(core_alerts.py logs hearthd alerts without cueing HearthMem/HearthImmune/Deception; HearthShell "
            "clipboard IOCs never reach HearthWall; HearthMem polls on fixed 5s timers; monitor.py passes "
            "corroborated=False to LiquidImmuneSentinel). No quantitative baseline exists for cross-plane AI APTs."
        ),
        "hypothesis": (
            "Measuring M0 (current uncoupled HearthAV silos) across 14 cross-plane AI-APT campaigns (T01-T14), "
            "12 minimal-pair benign twins (B01-B12), 8 mutual-cueing checks (CUEE), 7 adversarial cohesion checks (AERS), "
            "and a Horowitz/Carroll/LeSueur/Balasubramanian 1-hour laptop energy model will expose severe blindness "
            "(CPDR < 45%, CUEE < 20%) while still wasting energy on periodic idle polling (> 500 idle wakes/hr)."
        ),
        "null_hypothesis": (
            "H0: Uncoupled silos (M0) already achieve CPDR >= 85% and CUEE >= 75% with <= 2.0 J/hr energy, "
            "falsifying the need for a cohesive cross-subsystem fabric."
        ),
        "acceptance_criteria": (
            "Reproducible SHA-256-deduplicated corpus + energy model executed in air-gapped Linux 6.8 KVM VM "
            "(hearthav-kvm-testvm:v1) with 0 host leaks and recorded S7_C0_BASELINE metrics."
        ),
        "mechanism": "Deterministic multi-plane timeline replay harness + Horowitz/Carroll/LeSueur/Balasubramanian 1-hr energy model.",
    },
    {
        "id": "H2",
        "cycle": "S7-C1",
        "status": "PROPOSED",
        "owner_agent": "Cohesion & VoI Sensing Architect",
        "branch": "research/hearthmesh-v1",
        "title": "Naive Always-On All-to-All Eager Cross-Subsystem Correlation (M1)",
        "problem": "Naive enterprise EDR/XDR approaches wire every subsystem to broadcast eagerly to every other subsystem on 1 Hz polling.",
        "hypothesis": (
            "Eager all-to-all cross-cueing + 1 Hz continuous synchronization across all 8 subsystems (M1) will "
            "raise CPDR above M0 while maintaining acceptable battery energy and benign workflow FPR."
        ),
        "null_hypothesis": (
            "H0: M1 causes catastrophic battery drain (> 25 J/hr, >= 3,600 idle wakes/hr), unbounded RAM growth "
            "under process/event floods (> 512 KiB), cue-storm DoS vulnerability, and unacceptable benign disruption (BTFR >= 15%)."
        ),
        "acceptance_criteria": "CPDR >= 90%, BTFR <= 1.0%, BEEP >= 80%, fixed_memory_kib <= 512 KiB (expected to be FALSIFIED -> REJECTED).",
        "mechanism": "Eager broadcast cueing + 1 Hz full-process/full-file sync polling + unbounded entity map (empirical E_ref_naive).",
    },
    {
        "id": "H3",
        "cycle": "S7-C1",
        "status": "PROPOSED",
        "owner_agent": "Cohesion & VoI Sensing Architect",
        "branch": "research/hearthmesh-v1",
        "title": "Naive Independent Bayesian / Fisher Product Fusion Across Subsystems (M2)",
        "problem": "Combining weak cross-subsystem signals by multiplying likelihood ratios / Fisher p-values assumes statistical independence.",
        "hypothesis": (
            "Multiplying likelihood ratios across all incoming HearthAV subsystem signals (M2) will catch "
            "micro-fragmented AI APTs (T01, T07) without harming benign workflow precision."
        ),
        "null_hypothesis": (
            "H0: Multiplying correlated same-cause alerts (B08, B01, B10) and circular cue echoes violates Vovk-Wang "
            "dependence bounds, exploding benign twin FPR (BTFR >= 20%) and failing AERS double-counting & echo checks."
        ),
        "acceptance_criteria": "CPDR >= 90%, BTFR <= 1.0%, AERS >= 90% (expected to be FALSIFIED -> REJECTED).",
        "mechanism": "Classical naive-Bayes independent log-LR summation across all alerts without plane partitioning or anti-echo tokens.",
    },
    {
        "id": "H4",
        "cycle": "S7-C1",
        "status": "PROPOSED",
        "owner_agent": "Cohesion & VoI Sensing Architect",
        "branch": "research/hearthmesh-v1",
        "title": "Static Threshold Union + Single-PID 5-Minute Fixed Window (M3)",
        "problem": "Simple SIEM-style OR/capped-sum correlation over a single PID and 5-minute window avoids exponential blowup.",
        "hypothesis": (
            "A bounded single-PID 5-minute additive score union across subsystems (M3) eliminates M2's double-counting "
            "while maintaining high AI-APT recall."
        ),
        "null_hypothesis": (
            "H0: M3 misses 18-hour low-and-slow APTs (T07), cross-PID inode laundering (T06), 350ms flash-and-vanish "
            "implants (T04), Goyal mimicry-padded APTs (T08), and still trips on single-plane noisy benign twins (B12)."
        ),
        "acceptance_criteria": "CPDR >= 90%, BTFR <= 1.0%, AERS >= 85% (expected to be FALSIFIED -> REVISED/REJECTED).",
        "mechanism": "Single-PID 300s sliding window with linear threshold union and no causal edges or dynamic cueing.",
    },
    {
        "id": "H5",
        "cycle": "S7-C2",
        "status": "PROPOSED",
        "owner_agent": "Cohesion & VoI Sensing Architect",
        "branch": "research/hearthmesh-v1",
        "title": "Uncued Orthogonal-Plane e-Fusion (OP-eFuse) + 3-Hop CTEG + CRC-Mesh (M4)",
        "problem": "Need dependence-safe cross-plane fusion immune to double-counting, mimicry dilution, PID laundering, and 18h slow burns.",
        "hypothesis": (
            "Partitioning HearthAV into orthogonal physical planes (Static, Kernel, Memory, Network, Deception, Intent, Integrity), "
            "merging within-plane/same-cause signals via Vovk-Wang arithmetic e-merging, multiplying strictly across orthogonal planes "
            "with dual-scale continuous decay (120s/24h), per-plane capping, 3-hop attenuated CTEG edges, NODLINK 2-tier cache, and "
            "CRC-Mesh R0-R5 ladder (M4) will achieve BTFR=0.0% and AERS=100% while catching T01, T06, T07, T08, T11, T12, T13."
        ),
        "null_hypothesis": (
            "H0: Without event-driven Value-of-Information mutual cueing, M4 still misses <400ms flash-and-vanish (T04), "
            "inbound-CVE-to-memory RCE (T03), pre-exfil honeyfile interception (T05), and pre-encrypt shadow snapshots (T09), "
            "failing CUEE (< 50%) and periodic polling battery targets."
        ),
        "acceptance_criteria": "BTFR == 0.0%, AERS == 100%, CPDR >= 70% (proves Pillars 1, 2, 4 while motivating Pillar 3 VoI cueing).",
        "mechanism": "4-key CTEG + Vovk-Wang OP-eFuse + dual-scale Bateman/exp continuous decay + NODLINK 2-tier cache + CRC-Mesh.",
    },
    {
        "id": "H6",
        "cycle": "S7-C2",
        "status": "PROPOSED",
        "owner_agent": "Cohesion & VoI Sensing Architect",
        "branch": "research/hearthmesh-v1",
        "title": "Dormant-Until-Cued VoI Attentional Cascade (Uncoalesced Python M5)",
        "problem": "M4 lacks real-time cross-plane wakeups to intercept flash-and-vanish, pre-exfil, and inbound-RCE attacks at 0 Hz idle polling.",
        "hypothesis": (
            "Adding Howard/Krause-Guestrin Value-of-Information (VoI) event-driven mutual cueing across all 8 HearthAV "
            "subsystems with 0 Hz idle polling (M5) will hit CPDR=100%, BTFR=0.0%, and CUEE=100%."
        ),
        "null_hypothesis": (
            "H0: Without micro-burst race-to-idle coalescing and DoS-proof VoI token buckets, adversarial cue-storms "
            "(AERS-4) wake deep sensors excessively, violating battery/energy caps (> 3.5 J/hr) and latency SLAs."
        ),
        "acceptance_criteria": "CPDR == 100%, BTFR == 0.0%, CUEE == 100%, AERS == 100%, BEEP >= 94%, event_p99_us <= 50 us.",
        "mechanism": "Dormant Tier-0/1 attentional cascade + 8-edge mutual-cueing VoI selector without coalescing/DoS clamp.",
    },
    {
        "id": "H7",
        "cycle": "S7-C2",
        "status": "PROPOSED",
        "owner_agent": "Cohesion & VoI Sensing Architect",
        "branch": "research/hearthmesh-v1",
        "title": "Coalesced Token-Bucket VoI HearthMesh (Optimized Python M5b)",
        "problem": "M5 must withstand 5,000-event cue-storm battery DoS while obeying Le Sueur-Heiser Race-to-Idle energy physics.",
        "hypothesis": (
            "Adding 25ms Race-to-Idle cue coalescing, per-entity + global battery-aware VoI token buckets (battery lambda > AC), "
            "and fixed-slot keyed SipHash tables (M5b) achieves 100% CPDR/CUEE/AERS/PRVS, 0% BTFR, and 0 idle wakeups/hr, "
            "while testing whether CPython meets <= 50 us p99 and >= 40x energy reduction vs M1."
        ),
        "null_hypothesis": (
            "H0: CPython interpreter overhead hits an irreducible per-event latency/CPU energy ceiling, proving compiled "
            "zero-unsafe Rust graduation (M6 / H8) is required for sub-10us p99 and >= 40x laptop energy savings."
        ),
        "acceptance_criteria": "CPDR=100%, BTFR=0%, CUEE=100%, AERS=100%, PRVS=100%, event_p99_us <= 50 us, BEEP >= 94%.",
        "mechanism": "25ms coalesced VoI dispatcher + dual token buckets + fixed-capacity 2-tier SipHash CTEG in pure Python.",
    },
    {
        "id": "H8",
        "cycle": "S7-C3",
        "status": "PROPOSED",
        "owner_agent": "Rust Core & Python Mesh Engineer",
        "branch": "research/hearthmesh-v1",
        "title": "Graduate HearthMesh v1 to Zero-Unsafe Rust (hearth-fusion::mesh + hearthd) & Flat Python (hearth_mesh + monitor/immune/shell)",
        "problem": "Production HearthAV needs sub-10us zero-unsafe Rust core cohesion in hearthd paired with fail-closed Python session cohesion.",
        "hypothesis": (
            "Graduating M6 into `#![forbid(unsafe_code)]` Rust (`HearthAV/core/crates/hearth-fusion/src/mesh/` + `hearthd` wiring) "
            "and flat-runtime Python (`HearthAV/src/monitoring/{hearth_mesh_rules.py,hearth_mesh.py}` + live wiring in `monitor.py`, "
            "`core_alerts.py`, `behavior.py`, `hearth_immune.py`, `bash_inspector.py` safe signal bridge) will achieve "
            "overall_mesh_score_pct >= 99.0%, CPDR=100%, BTFR=0.0%, CUEE=100%, AERS=100%, BEEP >= 98% (>= 40x vs M1 & < M0), "
            "native Rust p99 <= 10 us, PRVS=100%, ZREG=100%, and 100% Rust<->Python catalog parity."
        ),
        "null_hypothesis": (
            "H0: Graduating into production introduces Rust clippy/rustdoc failures, import cycles, gen_docs drift, "
            "Rust<->Python parity mismatches, or unseen bypasses discovered by Independent Read-Only Red-Team (Law 4 & Law 5)."
        ),
        "acceptance_criteria": (
            "overall_mesh_score_pct >= 99.0%, CPDR=100%, BTFR=0.0%, CUEE=100%, AERS=100%, BEEP >= 98%, "
            "p99 <= 10 us (Rust), PRVS=100%, ZREG=100%, gen_docs --check EXIT 0, cargo test/clippy/doc PASS, "
            "AND subsequent Independent Read-Only Red-Team Law 4 + Law 5 unconditional ACCEPT."
        ),
        "mechanism": "Zero-unsafe Rust hearth-fusion::mesh + hearthd live wire + flat Python hearth_mesh_rules/hearth_mesh + monitor/immune/shell integration.",
    },
]


def main() -> int:
    for h in HYPOTHESES:
        tracker.upsert_hypothesis(h)
    tracker.append_event(
        "HYPOTHESES_REGISTERED",
        "Coordinator",
        f"Registered {len(HYPOTHESES)} falsifiable hypotheses (H1-H8) with explicit H0 null hypotheses before architecture code (Law 1).",
    )
    print(f"Registered {len(HYPOTHESES)} hypotheses into {tracker.HYPOTHESES_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
