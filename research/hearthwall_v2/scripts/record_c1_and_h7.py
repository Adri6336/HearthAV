#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record S6-C0/C1 empirical KVM verdicts (H1-H6) and register falsifiable H7 (Law 1 & Law 2)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_wall as tracker  # noqa: E402

REPORT = Path(__file__).resolve().parents[1] / "reports" / "s6_ablation_m0_m5.json"


def main() -> int:
    data = json.loads(REPORT.read_text(encoding="utf-8"))
    res = data["results"]
    kernel = data["vm_kernel"]

    # Record C0 baseline and C1 M5 initial candidate into benchmark history
    tracker.record_benchmark_cycle({
        "cycle_id": "S6_C0_BASELINE",
        "description": "Unmodified HearthWall v1 / hearth-netlink baseline (M0) in air-gapped KVM",
        "vm_kernel": kernel,
        "summary": res["M0"]["summary"],
        "categories": res["M0"]["categories"],
    })
    tracker.record_benchmark_cycle({
        "cycle_id": "S6_C1_M5_INITIAL",
        "description": "Controlled M0..M5 ablation in air-gapped KVM (exposes Wi-Fi TX tail & SLRU cold-start flood gaps)",
        "vm_kernel": kernel,
        "summary": res["M5"]["summary"],
        "categories": res["M5"]["categories"],
    })

    updates = [
        {
            "id": "H1",
            "status": "ACCEPTED",
            "vm_evidence": res["M0"]["summary"],
            "conclusion": "ACCEPTED: M0 baseline confirmed severe direct-intrusion blindness in KVM (APDR=25.0% [3/12], DCPE=0.0%, SPOF=16.67%, Overall=64.16%).",
        },
        {
            "id": "H2",
            "status": "REJECTED",
            "vm_evidence": res["M1"]["summary"],
            "conclusion": "REJECTED (Law 2): M1 naive userspace IPS scored BEEP=10.34% (14.50 J/hr, 36,000 idle wakeups/hr, 1,053 KiB RAM), BTFR=20.0% FPs, and Overall=57.75%. Establishes E_ref_naive=14.90 J/hr.",
        },
        {
            "id": "H3",
            "status": "REJECTED",
            "vm_evidence": res["M2"]["summary"],
            "conclusion": "REJECTED (Law 2): M2 static rate-limit + naive stateful tarpit suffered catastrophic Wi-Fi TX radio tail explosion (59.71 J/hr = 4.0x WORSE than M1!), 30.0% workflow FPR, and forged-source Self-DoS (SPOF=16.67%).",
        },
        {
            "id": "H4",
            "status": "REVISED",
            "vm_evidence": res["M3"]["summary"],
            "conclusion": "REVISED: M3 single-scale fast TRW preserved 0% FPR and 0 idle wakeups (3.69 J/hr), but missed slow, distributed, stealth, and service-layer APT probes (APDR=25.0%, DCPE=0.0%, Overall=63.84%).",
        },
        {
            "id": "H5",
            "status": "REVISED",
            "vm_evidence": res["M4"]["summary"],
            "conclusion": "REVISED: M4 jumped APDR to 91.67% (11/12) with 0.0% FPR and 0 idle wakes, but KVM exposed two genuine flaws: (1) 10k-IP flood evicted probe #1 from 512-slot probation SLRU (SPOF=66.67%), (2) repeated ipaddress parsing & 6x SipHash caused p99=100.79 us & 7.42 J/hr CPU.",
        },
        {
            "id": "H6",
            "status": "REVISED",
            "vm_evidence": res["M5"]["summary"],
            "conclusion": "REVISED: M5 hit 100.0% APDR (12/12), 0.0% FPR, and 100.0% DCPE (2.58b entropy, 18x tarpit), but KVM falsified energy & latency gates: prolonged 3s-spaced scanner triggered 400 uncoalesced Wi-Fi TX tails (16.27 J/hr!), SLRU cold-start flood eviction failed (SPOF=83.33%), and p99=103.87 us. Opens H7.",
        },
        {
            "id": "H7",
            "cycle": "S6-C2",
            "status": "PROPOSED",
            "parent_hypothesis": "H6",
            "title": "HearthWall v2-Opt (M5b): Finite-Challenge EB-Mirage + 16 KiB Pre-SLRU Shadow Sketch + Kirsch-Mitzenmacher Double-Hashing + Zero-Parse Fast-Path",
            "owner_agent": "Adaptive Firewall & Deception Architect",
            "branch": "research/hearthwall-v2",
            "problem": "M5 (H6 REVISED) hit 100% APDR/DCPE and 0% FPR, but KVM revealed 3 root causes: (1) prolonged SYN-only scanner woke Wi-Fi TX radio 400x/hr (16.27 J/hr), (2) 10k-IP spoof flood evicted probe #1 from probation SLRU before probe #2 arrived, (3) redundant ipaddress parsing & 6x SipHash rounds caused p99=103.87 us and 7.45 J/hr CPU.",
            "hypothesis": "Adding (a) Finite-Challenge Mirage Backoff (K_challenge=3 stateless SYN-ACKs per peer per 10-min epoch, then 0-TX silent drop for unverified scanners — cutting Wi-Fi tail energy >50x), (b) a 16 KiB zero-eviction 2x2048 decaying Pre-SLRU Host Shadow Sketch promoting repeat slow scanners directly to protected SLRU despite arbitrary spoof floods, and (c) Zero-Parse Tier-00 fast-path + Kirsch-Mitzenmacher double-hashing (1 keyed hash instead of 6) will raise M5b to APDR=100%, BTFR=0%, DCPE=100%, SPOF=100%, BEEP>=92%, pkt_p99_us<=20 us, Overall>=98.5%.",
            "null_hypothesis": "Finite-challenge backoff reduces DCPE (<100%), shadow sketch introduces false positives on benign twins (BTFR>0%), or Python p99 remains >25 us.",
            "acceptance_criteria": "Overall >= 98.5%, APDR = 100%, BTFR = 0%, DCPE = 100%, SPOF = 100%, BEEP >= 92%, pkt_p99_us <= 20.0, fixed_memory_kib <= 512 KiB.",
            "mechanism": "K_challenge=3 backoff + 16 KiB decaying host shadow sketch + Kirsch-Mitzenmacher double hashing + Tier-00 zero-parse fast-path.",
        },
    ]
    for u in updates:
        tracker.upsert_hypothesis(u)

    tracker.update_agent("Network Corpus", status="DONE", focus="Delivered 22-scenario corpus, energy physics model & S6-C0 baseline")
    tracker.update_agent("Adaptive Firewall", status="ACTIVE", focus="Engineering H7 (M5b) Finite-Challenge EB-Mirage, 16 KiB Shadow Sketch & Double-Hashing")
    tracker.update_state(current_phase="Phase 2 · S6-C1 Complete (H2/H3 REJECTED, H4/H5/H6 REVISED) -> Testing H7 (M5b)")
    tracker.append_event(
        "VERDICTS_RECORDED",
        "Coordinator",
        "Recorded honest KVM S6-C1 verdicts: H1 ACCEPTED, H2/H3 REJECTED, H4/H5/H6 REVISED (Wi-Fi TX tail 16.27 J/hr & SLRU cold-start flood discovery). Opened H7 (M5b).",
    )
    print("Recorded S6-C0/C1 verdicts and proposed H7.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
