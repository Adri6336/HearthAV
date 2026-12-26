#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register falsifiable Session 6 hypotheses (H1-H6) with explicit H0 BEFORE experiments (Law 1)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_wall as tracker  # noqa: E402


HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "S6-C0",
        "status": "PROPOSED",
        "title": "Quantify HearthWall v1 / hearth-netlink Baseline Blindness on Slow, Distributed, Stealth & Deception Metrics",
        "owner_agent": "Network Corpus & Energy Scientist",
        "branch": "research/hearthwall-v2",
        "problem": "Production HearthAV firewall (hearth-netlink 10s @seen/@burst TCP-SYN counter + wall_xdp.bpf.c Strict-only malformed check + outbound-centric hearth-wall) has never been evaluated against ultra-slow APT scans, distributed /24 & /64 sweeps, stealth flag/OS fingerprinting, public-server pre-auth recon, forged-source Self-DoS, or active cyber deception.",
        "hypothesis": "Measuring unmodified M0 baseline across all 12 threat scenarios, 10 regular-user benign twins, 6 deception suites, 6 anti-spoofing suites, and the 1-hour laptop energy model inside air-gapped KVM will expose APDR <= 35%, DCPE = 0%, and SPOF <= 50%, establishing an honest C0 baseline.",
        "null_hypothesis": "M0 baseline already achieves APDR >= 80% and SPOF >= 80% without architectural upgrades.",
        "acceptance_criteria": "Deterministic KVM execution of S6_C0_BASELINE across all 8 metrics with 0 SHA-256 duplicates and reproducible JSON artifact.",
        "mechanism": "Faithful behavioral model M0 matching compile.rs (10s seen/burst 90/min burst 15), wall_xdp.bpf.c, and hearth-wall/src/policy.rs.",
    },
    {
        "id": "H2",
        "cycle": "S6-C1",
        "status": "PROPOSED",
        "title": "Naive Userspace Deep-Packet IPS (M1) Fails Laptop Battery, Tail-Latency & Flood-Memory Budgets",
        "owner_agent": "Adaptive Firewall & Deception Architect",
        "branch": "research/hearthwall-v2",
        "problem": "Traditional NIDS/IPS (Suricata/Zeek/Python-polling pattern) copy every packet to userspace, maintain unbounded per-IP flow tables, and poll timers at 10 Hz.",
        "hypothesis": "M1 will burn > 15 J/hr (BEEP < 30%), suffer > 2,000 KiB heap bloat under 50k-IP SYN floods, and incur workflow FPs on WebRTC/CGNAT/LAN traffic, empirically establishing E_ref_naive and proving why a kernel-split zero-polling architecture is required.",
        "null_hypothesis": "M1 achieves BEEP >= 85% and fixed_memory_kib <= 512 KiB while matching high APDR.",
        "acceptance_criteria": "Empirically falsify M1 on BEEP / memory / latency in KVM and record honest REJECTED verdict (Law 2).",
        "mechanism": "Controlled ablation architecture M1 with 10 Hz timer polling, per-packet userspace copies, and unbounded hash tables.",
    },
    {
        "id": "H3",
        "cycle": "S6-C1",
        "status": "PROPOSED",
        "title": "Aggressive Static Rate-Limiter + Naive Stateful Tarpit (M2) Suffers Self-DoS, Wi-Fi Radio Battery-Drain & Workflow FPs",
        "owner_agent": "Adaptive Firewall & Deception Architect",
        "branch": "research/hearthwall-v2",
        "problem": "PortSentry/Fail2ban/LaBrea-style firewalls ban aggressively on unverified SYNs and reply statefully to every closed-port probe.",
        "hypothesis": "M2 will fail SPOF (< 50%) via forged-source reflection-ban Self-DoS against gateway/DNS/CDN, explode Wi-Fi radio tail energy (Balasubramanian IMC 2009) under a scan flood (> 30 J/hr), and disrupt regular-user CGNAT/restart workflows (BTFR >= 10%).",
        "null_hypothesis": "M2 resists forged-source reflection-ban attacks and Wi-Fi TX battery drain while keeping BTFR <= 1%.",
        "acceptance_criteria": "Empirically falsify M2 on SPOF, BEEP, and BTFR in KVM and record REJECTED verdict (Law 2).",
        "mechanism": "Controlled ablation M2 with unverified SYN banning and unbounded stateful SYN-ACK tarpitting.",
    },
    {
        "id": "H4",
        "cycle": "S6-C1",
        "status": "PROPOSED",
        "title": "Single-Scale Fast TRW (M3, Jung et al. 2004) Achieves Low FPR on Fast Scans but Misses Slow, Distributed & Public-Service APT Recon",
        "owner_agent": "Adaptive Firewall & Deception Architect",
        "branch": "research/hearthwall-v2",
        "problem": "Classical TRW detects rapid vertical scans in 4-5 probes with low FPR, but uses a single short window and per-IP state without prefix sketches, public-service DPI, or deception.",
        "hypothesis": "M3 will keep BTFR = 0% and catch fast vertical scans, but drop APDR below 60% by missing 6-hour ultra-slow scans (T02), distributed /24 & /64 sweeps (T03), public-server pre-auth/CVE/Slowloris recon (T06/T09/T11), and yielding DCPE = 0%.",
        "null_hypothesis": "Single-scale TRW achieves APDR >= 95% and DCPE >= 90% without multi-scale sketches or deception.",
        "acceptance_criteria": "Quantify exact M3 recall gaps and record REVISED verdict motivating M4.",
        "mechanism": "Single-timescale (60s) sequential likelihood-ratio TRW with silent drop.",
    },
    {
        "id": "H5",
        "cycle": "S6-C2",
        "status": "PROPOSED",
        "title": "Dual-Scale Continuous-Time e-TRW-Sketch + Public-Service Guard (M4) Solves Slow/Distributed/AI-APT Detection with Zero Idle Wakeups",
        "owner_agent": "Adaptive Firewall & Deception Architect",
        "branch": "research/hearthwall-v2",
        "problem": "Detecting ultra-slow (hours), distributed (/24 & /64), credit-washed AI-APT, and exposed-service recon in <= 512 KiB fixed RAM with 0 Hz idle polling and 0% workflow FPR.",
        "hypothesis": "Combining lazy Cohen-Strauss dual-scale continuous-time decay (tau_fast=60s, tau_slow=6h), anytime-valid Ville e-processes with capped benign-credit dampening, SPICE lateral-port rarity weights, a 4x1024 decaying Count-Min + HLL-lite /24 & /64 prefix sketch, Tier-00 established bypass, and Tier-C Public-Service Guard will raise APDR >= 91% and BEEP >= 94% with BTFR = 0% and 0 idle wakeups/hr (while still lacking active deception DCPE).",
        "null_hypothesis": "Long-horizon 6h decay causes benign workflow drift (BTFR > 1%), or bounded sketch misses T02/T03/T10.",
        "acceptance_criteria": "APDR >= 91.0%, BTFR = 0.0%, BEEP >= 94.0%, idle_timer_wakeups_per_hr = 0, fixed_memory_kib <= 512 KiB.",
        "mechanism": "Tier-00 fast-path + Tier-A dual-scale e-TRW LRU + Tier-B /24 & /64 decaying sketch + Tier-C service guard (JA4, CVE paths, Slowloris, 1-byte split stream reassembly).",
    },
    {
        "id": "H6",
        "cycle": "S6-C2",
        "status": "PROPOSED",
        "title": "HearthWall v2 Full Synthesis (M5): e-TRW-Sketch + Energy-Budgeted Stateless Cryptographic Mirage & Coherent MTD (EB-Mirage)",
        "owner_agent": "Adaptive Firewall & Deception Architect",
        "branch": "research/hearthwall-v2",
        "problem": "Silent drop gives attackers free ground truth and cannot distinguish forged-source reflection-ban spoofing from real non-spoofed attackers; naive tarpits cause Wi-Fi radio battery-drain DoS and state exhaustion.",
        "hypothesis": "Adding EB-Mirage (SipHash-2-4 stateless SYN-cookie ISN encoding 0 B per-port state, coherent epoch-rotated OS stack personalities >= 2.0 bits entropy, win=16->0 ZWP micro-tarpit >= 10x attacker delay, cryptographic return-routability gate before active bans, dynamic open-port exclusion, strict <= 1.0x anti-amplification, and Wi-Fi-tail-aware global <= 8 pkt/s + per-peer TX token bucket) will achieve APDR = 100%, BTFR = 0%, DCPE = 100%, SPOF = 100%, BEEP >= 95%, FRLA = 100%, PRVS = 100%, and overall >= 98%.",
        "null_hypothesis": "Adding active deception violates BEEP (< 92%), breaks anti-amplification, collides with open services, or fails forged-source / cookie-replay tests.",
        "acceptance_criteria": "overall_wall_score_pct >= 98.0%, APDR = 100%, BTFR = 0%, DCPE = 100%, SPOF = 100%, BEEP >= 95%, pkt_p99_us <= 25.0, PRVS = 100%.",
        "mechanism": "Full M5 architecture integrating Tier-00 fast-path, e-TRW-Sketch, Tier-C service guard, and EB-Mirage.",
    },
]


def main() -> int:
    for hyp in HYPOTHESES:
        tracker.upsert_hypothesis(hyp)
    tracker.append_event(
        "HYPOTHESES_REGISTERED",
        "Coordinator",
        f"Registered {len(HYPOTHESES)} falsifiable hypotheses (H1-H6) with explicit H0 prior to KVM ablation (Law 1).",
    )
    print(f"Registered {len(HYPOTHESES)} hypotheses (H1-H6).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
