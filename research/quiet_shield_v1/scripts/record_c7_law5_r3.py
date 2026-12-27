#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5 R3 Audit (REVISE, 17/18 prior RCs closed, 4 final RCs RC-19..RC-22)
into the live Session 9 GTK tracker, marking H8 REVISED and opening H9."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_qs as tr  # noqa: E402

RT5R3 = SCRIPT_DIR.parent / "redteam" / "rt_law5_r3_report.json"


def main() -> int:
    rt = json.loads(RT5R3.read_text(encoding="utf-8"))
    new_rcs = [rc["id"] for rc in rt.get("new_root_causes", [])]

    tr.upsert_hypothesis({
        "id": "H8",
        "status": "REVISED",
        "conclusion": (
            "REVISED after Law 5 R3 Audit (verdict=REVISE, 0/298 SHA-256 overlap): "
            "17/18 prior root causes verified CLOSED (including RC-06, RC-12, RC-14, RC-15, RC-16, RC-17, RC-18), "
            "while 4 final surgical bugs were caught live (RC-19: NameError monotonic_boottime_ns in verify_thaw_ledger_mac "
            "+ earlier-seq duplicate nonce check; RC-20: maps_has_untrusted_exec rejecting standalone desktop libhi_core.so; "
            "RC-21: missing --no-sysctl CLI arg; RC-22: send_wall_cue_ipc EOF b'' returning True). Superseded by H9."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H9",
        "cycle": "S9-C7",
        "title": "Final Surgical Closure (RC-19..RC-22) & Law 5 R4 Unconditional ACCEPT",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/quiet-shield-v1",
        "status": "ACTIVE",
        "problem": (
            f"Law 5 R3 (20 brand-new unseen probes, 0/298 SHA-256 overlap) closed 17/18 prior RCs and caught "
            f"4 final surgical issues ({', '.join(new_rcs)}): 2 HIGH (RC-19, RC-20) and 2 MEDIUM (RC-21, RC-22)."
        ),
        "hypothesis": (
            "Fixing _boottime_ns() + earlier-seq duplicate thaw_nonce check (RC-19), scoping desktop-dir native .so "
            "allowance in defenses.rs strictly to the 4 exact HearthAV libs under verified standalone desktop installs (RC-20), "
            "registering --no-sysctl in setup_plan.add_protection_args (RC-21), and failing closed on EOF b'' in "
            "send_wall_cue_ipc (RC-22) closes all 22/22 RCs (RC-01..RC-22) and earns unconditional ACCEPT on Law 5 R4."
        ),
        "null_hypothesis": (
            "Fixing RC-19..RC-22 introduces a regression, breaks LOC/Clippy/Rustdoc/gen_docs gates, or fails Law 5 R4."
        ),
        "acceptance_criteria": (
            "22/22 prior RCs CLOSED; Law 5 R4 unseen generalization audit returns unconditional ACCEPT with 0 broken probes "
            "and 0/318+ SHA-256 overlap; M6 KVM == 100.00% (BTFR=0.00%); 486+ Rust/Clang-18 PASS; gen_docs --check EXIT 0."
        ),
        "mechanism": "Surgical 4-file fix across hearth_immune_ipc.py/hearth_immune.py, defenses.rs, setup_plan.py, and hearth_mesh.py.",
        "vm_evidence": {
            "law5_r3_verdict": rt.get("verdict"),
            "prior_rcs_closed": "17/18",
            "probes_defended": rt.get("probes_defended"),
            "probes_broken": rt.get("probes_broken"),
            "sha256_overlap_vs_298": rt.get("sha256_overlap_with_prior_298"),
            "new_root_causes": new_rcs,
        },
        "conclusion": "ACTIVE: Applying 4 surgical fixes (RC-19..RC-22).",
    })

    tr.update_agent(
        "Independent Red-Team Reviewer",
        status="DONE",
        focus="Law 5 R3 complete: REVISE (17/18 prior RCs closed, 16/20 unseen probes held, 4 final RCs RC-19..RC-22, 0/298 overlap)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Closing final 4 surgical RCs (RC-19..RC-22) for H9",
    )
    tr.update_state(
        current_phase="Phase 5 · Law 5 R3 Closed 17/18 RCs & Caught 4 Final Bugs (RC-19..RC-22) -> Executing H9",
    )
    tr.append_event(
        "REDTEAM_LAW5_R3",
        "Independent Red-Team Reviewer",
        "Law 5 R3 Verdict: REVISE on c215769 (17/18 prior RCs CLOSED, 16/20 unseen probes held, 0/298 SHA-256 overlap, 4 final RCs RC-19..RC-22). H8 REVISED; H9 opened.",
        details={"verdict": rt.get("verdict"), "new_root_causes": new_rcs},
    )
    tr.rebuild_notebook()
    print("Recorded Law 5 R3 REVISE and opened H9.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
