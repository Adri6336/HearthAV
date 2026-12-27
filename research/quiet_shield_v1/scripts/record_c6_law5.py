#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5 Generalization Audit R2 (REVISE, 10/11 prior RCs closed, 7 new RCs RC-12..RC-18)
into the live Session 9 GTK tracker, marking H7 REVISED and opening H8."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_qs as tr  # noqa: E402

RT5 = SCRIPT_DIR.parent / "redteam" / "rt_law5_report.json"


def main() -> int:
    rt = json.loads(RT5.read_text(encoding="utf-8"))
    new_rcs = [rc["id"] for rc in rt.get("new_root_causes", [])]

    tr.upsert_hypothesis({
        "id": "H7",
        "status": "REVISED",
        "conclusion": (
            "REVISED after Law 5 Unseen Generalization Audit R2 (verdict=REVISE, 0/272 SHA-256 overlap): "
            "10/11 Law 4 root causes verified CLOSED (RC-01..05, RC-07..11), while unseen generalization "
            "probes exposed 7 subtle cross-language/edge-case root causes (RC-12..RC-18, keeping RC-06 OPEN: "
            "Python<->Rust wall-cue JSON schema mismatch, >64 KiB environ truncation, ledger MAC replay, "
            "curl/wget cred exfil ceiling, UidStorm collateral sever of rsync/thunderbird, installer.py <60000, "
            "and setup_core custom sysctl preservation). Superseded by H8."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H8",
        "cycle": "S9-C6",
        "title": "Law 5 Generalization Hardening: Close RC-12..RC-18 & Re-Close RC-06 for Unconditional ACCEPT",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/quiet-shield-v1",
        "status": "ACTIVE",
        "problem": (
            f"Law 5 R2 (26 brand-new probes, 0/272 SHA-256 overlap) closed 10/11 Law 4 RCs but found 7 "
            f"generalization root causes ({', '.join(new_rcs)}): 1 CRIT (RC-14), 4 HIGH (RC-12, RC-13, RC-15, RC-17), 2 MED (RC-16, RC-18)."
        ),
        "hypothesis": (
            "Fixing all 7 generalization findings — fail-closed >64KiB environ + non-symlink parent walk (RC-12), "
            "binding mark_false_positive/lineage_id in ledger HMAC + single-use nonce consumption + verified active_containment (RC-13), "
            "exact Python<->Rust wall-cue JSON schema parity + b'ok' reply check (RC-14), lowering non-exempt credential-read "
            "Transfer sensitivity to 1.0 + elevated_risk for curl/wget credential exfil (RC-15), scoping UidStorm backpressure "
            "strictly to risky/unverified/interpreter/credential actors so rsync/thunderbird suffer 0% collateral sever (RC-17), "
            "expanding packaging/installer.py:53 to 1000..65533 (RC-16), and preserving custom non-managed sysctl drop-ins + "
            "threading quiet_shield_sysctl (RC-18) — achieves 100.00% M6 KVM (BTFR=0.00%), 0 regressions, and unconditional ACCEPT on Law 5 R3."
        ),
        "null_hypothesis": (
            "Remediating RC-12..RC-18 breaks existing tests, introduces false positives on benign desktop workflows, or fails Law 5 R3."
        ),
        "acceptance_criteria": (
            "All 18 prior RCs (RC-01..RC-18) CLOSED; Law 5 R3 unseen generalization Red-Team audit returns unconditional ACCEPT "
            "with 0 broken probes and 0/298+ SHA-256 overlap; M6 KVM == 100.00% (BTFR=0.00%); all Rust/Clang-18/C11/Python/gen_docs green."
        ),
        "mechanism": "Surgical cross-language fixes across defenses.rs, wall.rs, hearth-wall/{flood,lib,policy,behavior/mod}.rs, hearth_mesh.py, hearth_immune{_ipc,}.py, packaging/installer.py, setup_core.py, and install-hearthav.sh.",
        "vm_evidence": {
            "law5_r2_verdict": rt.get("verdict"),
            "prior_rcs_closed": "10/11",
            "probes_defended": rt.get("probes_defended"),
            "probes_broken": rt.get("probes_broken"),
            "sha256_overlap_vs_272": rt.get("sha256_overlap_with_prior_272"),
            "new_root_causes": new_rcs,
        },
        "conclusion": "ACTIVE: Applying surgical fixes for RC-12..RC-18 across Rust and Python.",
    })

    tr.update_agent(
        "Independent Red-Team Reviewer",
        status="DONE",
        focus="Law 5 R2 complete: REVISE (10/11 prior RCs closed, 19/26 unseen probes held, 7 new RCs RC-12..RC-18, 0/272 overlap)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Closing RC-12..RC-18 (H8) across Rust hearthd/hearth-wall & Python mesh/immune/setup",
    )
    tr.update_state(
        current_phase="Phase 5 · Law 5 R2 Closed 10/11 RCs & Found 7 Edge-Case RCs (RC-12..RC-18) -> Executing H8 Hardening",
    )
    tr.append_event(
        "REDTEAM_LAW5_R2",
        "Independent Red-Team Reviewer",
        "Law 5 R2 Verdict: REVISE on 08a79e1 (10/11 Law 4 RCs CLOSED, 19/26 unseen generalization probes held, 0/272 SHA-256 overlap, 7 new RCs RC-12..RC-18). H7 REVISED; H8 opened.",
        details={"verdict": rt.get("verdict"), "new_root_causes": new_rcs},
    )
    tr.rebuild_notebook()
    print("Recorded Law 5 R2 REVISE and opened H8.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
