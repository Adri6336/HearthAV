#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Initialize falsifiable Session 11 hypotheses (H1-H10) BEFORE implementation (Law 1)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_proc as tracker  # noqa: E402

HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "S11_C0_BASELINE",
        "title": "Closed static dictionary (hs_atlas.bin) + naive comm achieves >= 80% VCR & >= 95% MDR",
        "owner_agent": "Coordinator",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "Pre-study suggested static CLI atlases miss daemons/libexec and naive comm misses all spoofing.",
        "hypothesis": "M1 (hs_atlas.bin + comm) covers >= 80% of executables and detects >= 95% of masquerades.",
        "null_hypothesis": "Zipfian distro tail yields VCR < 80% and comm-trust yields high false reassurance / low MDR.",
        "acceptance_criteria": "VCR >= 80% AND MDR >= 95%",
        "vm_evidence": "",
    },
    {
        "id": "H2",
        "cycle": "S11_C0_BASELINE",
        "title": "Always-polling (1 Hz) uncached sequential per-PID scanner meets battery & latency budget",
        "owner_agent": "Coordinator",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "Continuous background polling and redundant per-PID binary scans waste battery and UI responsiveness.",
        "hypothesis": "M2 (1 Hz poll + uncached dpkg + no inode dedup) achieves BEEP >= 95% and TTFT <= 200 ms.",
        "null_hypothesis": "1 Hz wakes + cold dpkg + duplicate reads violate 0 J/hr idle, TTFT <= 200 ms, and TTDC <= 2000 ms.",
        "acceptance_criteria": "BEEP >= 95% AND idle_j_hr == 0 AND TTFT <= 200 ms",
        "vm_evidence": "",
    },
    {
        "id": "H3",
        "cycle": "S11_C0_BASELINE",
        "title": "Uncontextualized static/CDLL/io_uring alarms keep benign twin FPR at 0.00%",
        "owner_agent": "Coordinator",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "Alerting on raw static coincidences, ctypes.CDLL, or io_uring without provenance triggers alert fatigue.",
        "hypothesis": "M3 (uncontextualized alarms) achieves BTFR == 0.00% on minimal-pair benign twins.",
        "null_hypothesis": "Legitimate prctl thread renames, signed OS binaries, and benign io_uring cause BTFR > 0%.",
        "acceptance_criteria": "BTFR == 0.00%",
        "vm_evidence": "",
    },
    {
        "id": "H4",
        "cycle": "S11_C1_M4",
        "title": "Stratified 5-tier cached vocabulary achieves VCR >= 99.8% and warm load <= 25 ms",
        "owner_agent": "Stream B",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "Uncached dpkg parsing took 2,221 ms and static dictionary alone missed >75% of desktop executables.",
        "hypothesis": "O4 grammars + HP_CURATED_VOCAB + hs_atlas + mtime-cached local OS oracles + Tier-3 structural fallback achieve VCR >= 99.8% (CP95 unexp <= 0.5%) and warm cache <= 25 ms.",
        "null_hypothesis": "Unseen packages/formats remain unexplained or SQLite cache fails mode/latency bounds.",
        "acceptance_criteria": "VCR >= 99.8% AND CP95_hi <= 0.5% AND warm_ms <= 25 ms",
        "vm_evidence": "",
    },
    {
        "id": "H5",
        "cycle": "S11_C1_M4",
        "title": "Hardened sanitize_single_line() neutralizes 100% of hostile Pango/BiDi/ANSI/LF/CR/TAB metadata",
        "owner_agent": "Stream A",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "Raw escape_display() preserved literal newlines enabling UI log forging (11/12).",
        "hypothesis": "Flattening LF/CR/TAB/VT/FF/LS/PS/NEL + escape_display(escape_pango_xml=True) achieves 100% UIINJ across >= 20 hostile payloads.",
        "null_hypothesis": "Any control character, BiDi override, or Pango tag passes unneutralized.",
        "acceptance_criteria": "UIINJ == 100.0%",
        "vm_evidence": "",
    },
    {
        "id": "H6",
        "cycle": "S11_C1_M4",
        "title": "Deterministic Reiter-Dale NLG + anti-reassurance guard achieves RQ >= 95% and FRR == 0.0%",
        "owner_agent": "Stream A",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "Raw OS metadata is dense jargon (FKGL ~9.5+) and lacks epistemic caveats.",
        "hypothesis": "Plain-English realizer + jargon glosser + Miller contrastive phrases + FORBIDDEN_REASSURANCE_PHRASES guard achieve FKGL <= 7.0, 0 acronyms/100w, 5/5 completeness, FRR == 0.0%.",
        "null_hypothesis": "FKGL > 7.0, acronyms leak, completeness < 5/5, or forbidden reassurance appears.",
        "acceptance_criteria": "RQ >= 95.0% AND FKGL <= 7.0 AND FRR == 0.0%",
        "vm_evidence": "",
    },
    {
        "id": "H7",
        "cycle": "S11_C2_M5",
        "title": "Identity-verified multi-engine fusion + io_uring/AI-APT correlation achieves MDR >= 99% & BTFR == 0%",
        "owner_agent": "Stream C",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "No single engine catches masquerading, memfd, LD_PRELOAD, anon RWX, io_uring bypass, and Python LotL chains simultaneously without benign FPs.",
        "hypothesis": "Fusing kernel Kthread/TOCTOU/exe + HearthMem + HearthProbe + HearthShell AST (with prctl(PR_SET_NAME) refinement) + io_uring/lineage/pipe correlation + provenance calibration achieves MDR >= 99% and BTFR == 0.00%.",
        "null_hypothesis": "Stealth vector slips past fusion OR benign twin (prctl, libffi, signed OS binary) triggers uncontextualized HIGH/CRITICAL alarm.",
        "acceptance_criteria": "MDR >= 99.0% AND BTFR == 0.00% AND SLR == 0.0%",
        "vm_evidence": "",
    },
    {
        "id": "H8",
        "cycle": "S11_C2_M5",
        "title": "On-request two-pass inode-dedup streaming achieves 0 J/hr idle, TTFT <= 200 ms, TTDC <= 2000 ms, DoS < 250 ms",
        "owner_agent": "Stream C",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "Sequential scanning and unbounded /proc traversal risk slow UX, battery drain, and FD/symlink-loop DoS.",
        "hypothesis": "Two-pass streaming with inode dedup, bounded FD/cmdline caps, and 0 background timers achieves BEEP >= 95%, >= 2x DRAM energy reduction, and < 250 ms DoS resilience.",
        "null_hypothesis": "TTFT > 200 ms, TTDC > 2000 ms, idle wakes > 0, or DoS bomb exceeds 250 ms.",
        "acceptance_criteria": "BEEP >= 95.0% AND idle_j_hr == 0 AND TTFT <= 200 ms AND TTDC <= 2000 ms",
        "vm_evidence": "",
    },
    {
        "id": "H9",
        "cycle": "S11_C3_REDTEAM",
        "title": "Independent Law 4 Red-Team Wargame finds zero bypasses, DoS, cache poisoning, or leaks",
        "owner_agent": "Red-Team Auditor",
        "branch": "research/proc/redteam",
        "status": "PROPOSED",
        "problem": "Blue-Team cannot objectively certify its own security (Law 4).",
        "hypothesis": "M5 withstands 40+ SHA-256-disjoint adversarial KVM probes (TOCTOU, cache symlinks, metadata injection, io_uring, provenance abuse, benign twins).",
        "null_hypothesis": "Red-Team discovers bypasses, crashes, FPs, or metadata/cache vulnerabilities requiring root-cause remediation (RC-01..N).",
        "acceptance_criteria": "0 CRIT/HIGH findings AND unconditional ACCEPT",
        "vm_evidence": "",
    },
    {
        "id": "H10",
        "cycle": "S11_C4_GEN",
        "title": "Hardened M6* passes Law 5 generalization audit (12+ brand-new unseen probes) & zero regressions",
        "owner_agent": "Coordinator + Red-Team",
        "branch": "research/process-inspector-v1",
        "status": "PROPOSED",
        "problem": "Targeted fixes can overfit original wargame cases unless re-tested on unseen variants (Law 5).",
        "hypothesis": "M6* closes all RC-01..N at root cause, defeats 12+ brand-new generalization probes, and passes all HearthAV unit/docs/KVM gates.",
        "null_hypothesis": "Any generalization variant bypasses M6* or any HearthAV regression occurs.",
        "acceptance_criteria": "Unconditional Law 5 ACCEPT AND ZREG == 100%",
        "vm_evidence": "",
    },
]


def main() -> int:
    for h in HYPOTHESES:
        tracker.upsert_hypothesis(h)
    tracker.append_event("HYPOTHESES", "Coordinator", f"Registered {len(HYPOTHESES)} falsifiable hypotheses (H1-H10) per Law 1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
