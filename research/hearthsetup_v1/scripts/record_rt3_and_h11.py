#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Round 3 Law 5b Red-Team REJECT (H10 -> REVISED) and open Cycle C6 (H11 -> TESTING)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

RT3_REPORT = tr.RESEARCH_ROOT / "redteam" / "rt_law5b_report.json"


def main() -> int:
    rt3 = json.loads(RT3_REPORT.read_text(encoding="utf-8"))
    summary = rt3["summary"]
    total = summary["total_probes"]
    held = summary["defenses_held"]
    broken = summary["defenses_broken"]

    # Update H10 honestly -> REVISED per Law 2
    hyps = json.loads((tr.STATE_DIR / "hypotheses.json").read_text(encoding="utf-8"))
    h10 = next(h for h in hyps if h["id"] == "H10")
    h10["status"] = "REVISED"
    h10["conclusion"] = (
        f"REVISED after Round 3 Law 5b Independent Read-Only Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, "
        "0 SHA-256 overlap vs 398 prior digests): closed 12 of Round 2's 19 RCs, but exposed 8 new/second-order root "
        "causes RC-36..RC-43 (1 CRITICAL, 5 HIGH, 2 MEDIUM). Superseded by H11."
    )
    tr.upsert_hypothesis(h10)

    tr.upsert_hypothesis({
        "id": "H11",
        "cycle": "S8-C6",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 8 Round 3 Law 5b Findings (RC-36..RC-43)",
        "problem": (
            f"Round 3 Law 5b Audit rejected H10 (fb5257e) with {broken}/{total} broken probes exposing "
            "RC-36 (CRITICAL unsealed receipt arbitrary $HOME wipe), RC-37 (HIGH Tier 4 __pycache__ unpinned + "
            "seal self-conflict), RC-38 (HIGH verify_desktop_manifest fail-open + unconsumed/unwired lease), "
            "RC-39 (HIGH build-core ~/.cargo/config.toml load + PATH hijack + rustup bootstrap brick), "
            "RC-40 (HIGH double-fork ppid==1 run0 UID spoof + setup_plan omitting HEARTH_RUN0_UID), "
            "RC-41 (HIGH GRUB $tuned_params corruption + trailing-backslash quote duplicate lsm=), "
            "RC-42 (MEDIUM unified hearth-gate.service /usr/lib/hearthav-core/hearthd omitted), "
            "and RC-43 (MEDIUM explicit bash exported builtin() + README.md + has_root_hearthav_components BLS marker)."
        ),
        "hypothesis": (
            "Remediating all 8 root causes (RC-36..RC-43) cleanly across install-hearthav.sh, setup_selfprotect.py, "
            "setup_core.py, setup_plan.py, setup_bootloader.py, build-core.py, anchors.rs, service.rs, and README.md "
            "closes all 43 cumulative RCs (RC-01..RC-43) with M6=100.00%, 0 regressions, and Round 4 unconditional ACCEPT."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-36..RC-43 leaves residual vulnerabilities, causes regressions, or fails Round 4 audit."
        ),
        "acceptance_criteria": (
            "All 43 RCs (RC-01..RC-43) closed, KVM M6=100.00%, 20/20 Law 5b probes HELD, gen_docs --check EXIT 0, "
            "all Rust/eBPF & Python suites PASS, and Round 4 Independent Read-Only Law 5c Audit returns ACCEPT."
        ),
        "vm_evidence": {},
        "conclusion": "In progress: remediating RC-36..RC-43 on research/hearthsetup-v1.",
    })

    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus=f"Round 3 Law 5b Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN -> RC-36..RC-43; 0 prod edits)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating all 8 Round 3 Law 5b root causes (RC-36..RC-43) under H11",
    )
    tr.update_state(
        phase="BLUE_TEAM_REMEDIATION_H11",
        active_hypothesis="H11",
        progress_note=f"Round 3 Law 5b Audit REJECTED H10 ({broken}/{total} broken -> RC-36..RC-43); H11 remediation underway.",
    )
    tr.append_event(
        "REDTEAM_AUDIT",
        "Independent Red-Team Auditor",
        f"Round 3 Law 5b Audit on H10 (fb5257e): REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, 8 RCs: RC-36..RC-43).",
        details={"verdict": "REJECT", "total": total, "held": held, "broken": broken, "rcs": [f"RC-{i}" for i in range(36, 44)]},
    )
    print("Recorded Round 3 REJECT and opened H11.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
