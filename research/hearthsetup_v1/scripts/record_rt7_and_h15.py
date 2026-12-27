#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Round 7 Law 5f Red-Team REJECT (H14 -> REVISED) and open Cycle C10 (H15 -> TESTING)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

RT7_REPORT = tr.RESEARCH_ROOT / "redteam" / "rt_law5f_report.json"


def main() -> int:
    rt7 = json.loads(RT7_REPORT.read_text(encoding="utf-8"))
    summary = rt7["summary"]
    total = summary["total_probes"]
    held = summary["defenses_held"]
    broken = summary["defenses_broken"]

    hyps = json.loads((tr.STATE_DIR / "hypotheses.json").read_text(encoding="utf-8"))
    h14 = next(h for h in hyps if h["id"] == "H14")
    h14["status"] = "REVISED"
    h14["conclusion"] = (
        f"REVISED after Round 7 Law 5f Independent Read-Only Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, "
        "0 CRITICAL, 0 MEDIUM, 0 SHA-256 overlap vs 478 prior digests): closed RC-56 completely and verified all 7 "
        "cross-layer probes & 4 benign twins, while exposing 2 surgical HIGH edge cases RC-58..RC-59. Superseded by H15."
    )
    tr.upsert_hypothesis(h14)

    tr.upsert_hypothesis({
        "id": "H15",
        "cycle": "S8-C10",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of Both Round 7 Law 5f Findings (RC-58..RC-59)",
        "problem": (
            f"Round 7 Law 5f Audit rejected H14 (b0dcbac) with {broken}/{total} broken probes exposing 0 CRITICAL, "
            "0 MEDIUM, and 2 surgical HIGH edge cases: RC-58 (setup_bootloader.py non-empty POSIX ${var:-...}/${var:+...} "
            "parameter expansion corruption & _parse_lsm_token missing item regex) and RC-59 (setup_core.py "
            "_is_monotonic_protection_upgrade early return on wall/gate upgrade before validating kernel_cfg/lsm_path, "
            "allowing guarded->cgroup kernel downgrade when bpf is absent from live kernel)."
        ),
        "hypothesis": (
            "Remediating RC-58 (strict ^[a-z0-9_]+$ LSM item validation, fail-closed ValueError on non-empty POSIX "
            "${var:...} parameter expansions, and full [ref.start(), ref.end()) overlap tracking in setup_bootloader.py) "
            "and RC-59 (3-axis (wall, gate, kernel) partial-order monotonicity check in setup_core.py that always "
            "validates O_NOFOLLOW kernel_cfg & lsm_path first and rejects any axis decrease) closes all 59 cumulative "
            "RCs (RC-01..RC-59) with 0 regressions and Round 8 unconditional ACCEPT."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-58..RC-59 leaves residual bypasses, breaks tests, or fails Round 8 Law 5g audit."
        ),
        "acceptance_criteria": (
            "All 59 RCs (RC-01..RC-59) closed, KVM M6=100.00%, 20/20 Law 5f probes HELD, gen_docs --check EXIT 0, "
            "all Rust/eBPF & Python suites PASS, and Round 8 Independent Read-Only Law 5g Audit returns ACCEPT."
        ),
        "vm_evidence": {},
        "conclusion": "In progress: remediating RC-58..RC-59 on research/hearthsetup-v1.",
    })

    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus=f"Round 7 Law 5f Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN -> RC-58..RC-59, 0 CRIT; 0 prod edits)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating both Round 7 Law 5f root causes (RC-58..RC-59) under H15",
    )
    tr.update_state(
        phase="BLUE_TEAM_REMEDIATION_H15",
        active_hypothesis="H15",
        progress_note=f"Round 7 Law 5f Audit REJECTED H14 ({broken}/{total} broken, 0 CRIT -> RC-58..RC-59); H15 remediation underway.",
    )
    tr.append_event(
        "REDTEAM_AUDIT",
        "Independent Red-Team Auditor",
        f"Round 7 Law 5f Audit on H14 (b0dcbac): REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, 0 CRIT, 2 RCs: RC-58..RC-59).",
        details={"verdict": "REJECT", "total": total, "held": held, "broken": broken, "rcs": ["RC-58", "RC-59"]},
    )
    print("Recorded Round 7 REJECT and opened H15.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
