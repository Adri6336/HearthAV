#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pre-register falsifiable Session 12 hypotheses H1-H12 (Law 1: before code)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_rescue as tracker  # noqa: E402

HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "C0_BASELINE",
        "title": "Shipped Rescue baseline (M0) covers L1-L7 stealth threats and TTFCF <= 15s",
        "owner_agent": "CorpusScientist",
        "branch": "research/orv2/corpus",
        "status": "PROPOSED",
        "problem": "Shipped Rescue runs ClamAV-first over mounted ext4 only without rawfs, provenance, persistence graphs, or V_live.",
        "hypothesis": "M0 achieves STR >= 80% and TTFCF <= 15 s on the synthetic L1-L7 Rescue v2 corpus.",
        "null_hypothesis": "M0 misses raw-disk, boot, provenance-tamper, initramfs, MACB/xattr, AI-APT persistence, and cross-view vectors and pays multi-second ClamAV-first TTFCF.",
        "acceptance_criteria": "STR >= 80.0% AND TTFCF <= 15.0 s AND XVIEW == 100.0%",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H2",
        "cycle": "C0_BASELINE",
        "title": "Eager ClamAV-first on unplugged DC battery (M1) stays within energy & thermal budgets",
        "owner_agent": "CorpusScientist",
        "branch": "research/orv2/corpus",
        "status": "PROPOSED",
        "problem": "Users often run offline rescue on laptops without noticing AC power is disconnected.",
        "hypothesis": "M1 avoids battery/thermal overload and achieves BEEP >= 90% with 0 s hardware throttling.",
        "null_hypothesis": "Eager ClamAV-first with uncontrolled concurrency triggers thermal throttling, rapid Li-ion drain, battery overheating, and lost partial results.",
        "acceptance_criteria": "BEEP >= 90.0% AND THERM == 100.0%",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H3",
        "cycle": "C0_BASELINE",
        "title": "Unanchored local dpkg bypass + bang-bang thermal (M2) is tamper-proof and smooth",
        "owner_agent": "CorpusScientist",
        "branch": "research/orv2/corpus",
        "status": "PROPOSED",
        "problem": "An AI APT with root can forge local /var/lib/dpkg/info/*.md5sums, and bang-bang pausing oscillates.",
        "hypothesis": "M2 catches forged local package DBs and keeps steady CPU variance <= 0.5 C^2.",
        "null_hypothesis": "M2 silently suppresses tampered Tier-A binaries matching forged local DBs and exhibits high bang-bang thermal variance.",
        "acceptance_criteria": "forged_db_caught == True AND steady_var <= 0.5 C^2",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H4",
        "cycle": "C0_BASELINE",
        "title": "Unsanitized hwmon + offline_rescue_v1 T3 (1.2 C margin, +15% boost) (M3) is safe",
        "owner_agent": "CorpusScientist",
        "branch": "research/orv2/corpus",
        "status": "PROPOSED",
        "problem": "Live hardware emits 65,261.85 C NVMe sentinels; v1 T3 overshot safe ceiling by 7.0 s / 5.5 s.",
        "hypothesis": "M3 handles all hostile hwmon/power_supply fixtures safely with 0.0 s thermal overshoot.",
        "null_hypothesis": "M3 accepts 0xFFFF sentinel limits or peripheral mouse batteries and overshoots the safe ceiling on ultrabook/dusty profiles.",
        "acceptance_criteria": "SENTINEL == 100.0% AND overshoot_s == 0.0",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H5",
        "cycle": "C1_STREAMS_AB",
        "title": "Tri-Domain HearthThermPower (H10b: 2.5 C margin, +8% boost) eliminates overshoot & protects battery",
        "owner_agent": "StreamA",
        "branch": "research/orv2/stream-a",
        "status": "PROPOSED",
        "problem": "offline_rescue_v1 T3 failed the <= 5 s overshoot gate and did not govern unplugged DC battery physics.",
        "hypothesis": "H10b PID + dT/dt with 2.5 C margin, +8% boost cap, [-20, 150] C sanitization, 1-2s NVMe poll, DC Critical-Power-Slope cap, backlight dimming, and SoC<=15% / T_batt>=45C auto-checkpoint achieves THERM=100% and SENTINEL=100%.",
        "null_hypothesis": "Any profile exhibits >0 s HW throttle, >0 s safe overshoot, >0.5 C^2 var, battery >42 C, or sensor/peripheral fuzz failure.",
        "acceptance_criteria": "THERM == 100.0% AND SENTINEL == 100.0% AND low_batt_checkpoint == True",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H6",
        "cycle": "C1_STREAMS_AB",
        "title": "Multi-distro anchored provenance (dpkg+APT+FDO, rpm SQLite, pacman mtree) blocks DB forgery",
        "owner_agent": "StreamB",
        "branch": "research/orv2/stream-b",
        "status": "PROPOSED",
        "problem": "Single-distro unanchored md5sums misses Fedora/Arch and trusts attacker-writable local DBs.",
        "hypothesis": "Anchored multi-distro provenance cuts ClamAV workload >= 75%, catches forged local DBs and relocated ELF trojans, and maintains 0% benign-twin FPR.",
        "null_hypothesis": "Unanchored local DB bypasses Tier-A tampering, RPM/pacman fail or OOM on bomb mtrees, or verified twins trigger FPs.",
        "acceptance_criteria": "CVR >= 75.0% AND forged_db_caught == True AND BTFR == 0.00%",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H7",
        "cycle": "C1_STREAMS_AB",
        "title": "8-stage Forensic-First + single-pass I/O + lazy ClamAV-Last achieves STR>=99%, TTFCF<=15s & BEEP>=96%",
        "owner_agent": "StreamB",
        "branch": "research/orv2/stream-b",
        "status": "PROPOSED",
        "problem": "Eager ClamAV-first wastes 968 MiB-5.8 GiB RSS and misses L1-L6 stealth & AI-APT persistence.",
        "hypothesis": "Running L1-L6 forensics first with Tier-A ordering, inode+SHA-256 dedup, post-consumer fadvise, and lazy Stage-7 ClamAV achieves STR>=99%, BTFR=0%, TTFCF<=15s, >=10x Quick / >=3.5x Full energy savings.",
        "null_hypothesis": "Forensic stages miss stealth/AI-APT vectors, route T12 wrong, trigger benign FPs, or double-read under fadvise.",
        "acceptance_criteria": "STR >= 99.0% AND BTFR == 0.00% AND TTFCF <= 15.0 s AND BEEP >= 96.0%",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H8",
        "cycle": "C2_INTEGRATION",
        "title": "Live-instantiated V_live<->V_off handoff & multi-FS Rescue integration closes rootkit gap cleanly",
        "owner_agent": "StreamC",
        "branch": "research/orv2/stream-c",
        "status": "PROPOSED",
        "problem": "Desktop one-shot Rescue staging does not pass V_live, excludes btrfs/xfs, and spawns ClamAV eagerly.",
        "hypothesis": "Staging HMAC/TPM-LSK-signed .vsnap alongside Rescue ESP files, preserving backward compatibility and integrating lazy ClamAV-Last + btrfs/xfs achieves XVIEW=100% and ZREG=100%.",
        "null_hypothesis": "Tampered/missing snapshots go undetected, desktop idle exceeds 0 J/hr, or existing offline_rescue/docs/setup tests regress.",
        "acceptance_criteria": "XVIEW == 100.0% AND desktop_idle == 0.0 J/hr AND ZREG == 100.0%",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H9",
        "cycle": "C2_INTEGRATION",
        "title": "Progressive plain-English Rescue UX achieves UIINJ=100% & FRR=0% with honest firmware boundaries",
        "owner_agent": "StreamC",
        "branch": "research/orv2/stream-c",
        "status": "PROPOSED",
        "problem": "Hostile filenames/ANSI/BiDi/Pango can spoof Rescue output; omitting SPI-flash/partial gaps misleads users.",
        "hypothesis": "Single-line sanitizer + contrastive non-floodable summaries + explicit SPI-flash/partial disclosures achieve UIINJ=100% and FRR=0%.",
        "null_hypothesis": "Any hostile escape/BiDi/Pango/surrogate slips through or any forbidden reassurance phrase appears.",
        "acceptance_criteria": "UIINJ == 100.0% AND FRR == 0.0%",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H10",
        "cycle": "C3_REDTEAM_R1",
        "title": "Independent Law 4 Red-Team Wargame (>=80 SHA-256-disjoint probes) finds zero unmitigated defects",
        "owner_agent": "RedTeamAuditor",
        "branch": "research/orv2/redteam",
        "status": "PROPOSED",
        "problem": "Self-testing creates confirmation bias; real attackers exploit parser bombs, forged DBs, and telemetry faults.",
        "hypothesis": "HearthRescue v2 resists >= 80 unseen adversarial probes + >= 10 benign twins under strict read-only audit.",
        "null_hypothesis": "Red-Team uncovers concrete RC-* bypasses, crashes, ReDoS bombs, or false positives requiring REVISE.",
        "acceptance_criteria": "verdict == ACCEPT AND overlap == 0 AND hearthav_edits_by_auditor == 0",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H11",
        "cycle": "C4_REDTEAM_R2",
        "title": "Blue-Team root-cause fixes generalize to Law 5 Round 2 unseen variants (>=30 new probes)",
        "owner_agent": "RedTeamAuditor",
        "branch": "research/orv2/redteam",
        "status": "PROPOSED",
        "problem": "Point patches often fail on alternate encodings, syntax, or layouts of the same bug class.",
        "hypothesis": "Structural fixes close all R1 RC-* and pass >= 30 unseen Round 2 generalization probes + >= 5 twins.",
        "null_hypothesis": "Generalization probes reveal residual defect variants requiring further root-cause remediation.",
        "acceptance_criteria": "r1_pass == 100% AND r2_pass == 100% AND twin_fp == 0%",
        "vm_evidence": "",
        "conclusion": "",
    },
    {
        "id": "H12",
        "cycle": "C5_REDTEAM_R3",
        "title": "Law 5b Final Convergence achieves UNCONDITIONAL ACCEPT with all 9 KPIs green on M6*",
        "owner_agent": "RedTeamAuditor",
        "branch": "research/orv2/redteam",
        "status": "PROPOSED",
        "problem": "Final verification requires independent unseen edge probes plus full regression and doc-drift closure.",
        "hypothesis": "Round 3 (>=15 new edge probes + R1 + R2 + twins) returns UNCONDITIONAL ACCEPT and M6* satisfies all 9 KPI gates.",
        "null_hypothesis": "Any new defect, twin FP, KPI gate miss, or gen_docs/test regression prevents graduation.",
        "acceptance_criteria": "verdict == UNCONDITIONAL ACCEPT AND overall_or_score_pct >= 99.0% AND gen_docs == 0",
        "vm_evidence": "",
        "conclusion": "",
    },
]


def main() -> int:
    for card in HYPOTHESES:
        tracker.upsert_hypothesis(card)
    tracker.append_event("HYPOTHESES", "Coordinator", f"Pre-registered {len(HYPOTHESES)} falsifiable hypotheses (H1-H12)")
    tracker.render_lab_notebook()
    print(f"Registered {len(HYPOTHESES)} hypotheses in {tracker.HYPOTHESES_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
