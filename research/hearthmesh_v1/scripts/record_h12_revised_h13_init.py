#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5d Red-Team REJECT on H12 (REVISED) and register falsifiable H13 before code edits."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import research_tracker_mesh as tracker


def main() -> int:
    rt5d_path = tracker.RESEARCH_ROOT / "redteam" / "rt_law5d_round5_h12_results.json"
    rt5d = json.loads(rt5d_path.read_text(encoding="utf-8"))

    tracker.upsert_hypothesis({
        "id": "H12",
        "status": "REVISED",
        "conclusion": (
            "REVISED following Law 5d Independent Read-Only Red-Team Audit (Round 5, Verdict: REJECT). "
            "H12 verified all 33 prior root causes (RC-01..RC-33) closed on their direct paths (28/28 Law 4 + 18/18 Law 5 + "
            "RC-29/30/33 cleanly closed), held 100% Rust<->Python engine parity across 90 cumulative probes (12/12 EQ Law 5d; "
            "90/90 EQ cumulative), and stayed at 502.50 KiB RAM. However, 12 brand-new SHA-256-disjoint Law 5d probes "
            "(0 overlap across 104 prior digests) uncovered 3 surgical fifth-order root causes (RC-34..RC-36: 1 CRITICAL, 2 HIGH; "
            "9/12 PASS, 3/12 FAIL): "
            "RC-34 shared-lineage child fork+execve('/usr/bin/dbus-daemon' or '/usr/bin/apt') mutating ent.esys_protected/benign_role "
            "without checking ent.last_pid==pid && ent.last_start_ns==start_ns; "
            "RC-35 resolve_entity_key bypassing bare-PID (start_ns==0) UNVERIFIED_PID_TTL_NS (3s) whenever mapped entity has is_synthetic==false; "
            "RC-36 service.rs has_primary_card misclassifying zero-evidence fusion.suspicion/fw.shadow as primary cards and dropping Tier-Zero Cloud IMDS fusion.major. "
            "Escalating to H13 surgical fifth-order remediation."
        ),
        "redteam_round5": {
            "verdict": rt5d.get("verdict", "REJECT"),
            "law4_confirmed": "28/28 PASS (28/28 EQ)",
            "law5_confirmed": "18/18 PASS (18/18 EQ)",
            "law5d_passed": rt5d.get("security_passed", 9),
            "law5d_total": rt5d.get("total_probes", 12),
            "parity": "90/90 EQ (0 divergences)",
            "sha256_overlap": rt5d.get("sha256_disjointness", {}).get("overlap_count", 0),
            "root_causes": 3,
        },
    })

    tracker.upsert_hypothesis({
        "id": "H13",
        "title": "Fifth-Order Root-Cause Remediation of Law 5d Findings (RC-34..RC-36) & Final Convergence",
        "status": "TESTING",
        "statement": (
            "Guarding entity role mutations in register_exec_role() and unregister_exec_role() strictly on "
            "ent.last_pid == pid && ent.last_start_ns == start_ns so shared-lineage children can never launder E_sys/Pkg immunity "
            "onto an unverified parent (RC-34), enforcing bare-PID (start_ns == 0) UNVERIFIED_PID_TTL_NS (3s) inside "
            "resolve_entity_key() regardless of is_synthetic (evicting stale (pid,0) from both pid_index_latch and pid_index_cold, RC-35), "
            "and defining MeshEngine::is_scoring_primary_card(rule) in hearth-fusion/service.rs so advisory zero-evidence cards "
            "(fusion.suspicion, fw.shadow) never suppress live Tier-Zero fusion.major alerts (RC-36) will pass 12/12 Law 5d + "
            "28/28 Law 4 + 18/18 Law 5 probes with 100% Rust<->Python EQ parity, <=512 KiB RAM, 100.00% M6 score, and achieve "
            "UNCONDITIONAL ACCEPT in Round 6 Law 5e Final Sign-Off."
        ),
        "null_hypothesis": (
            "H0: H13 remediation either fails any of the 90 prior Red-Team probes (Law 4/5/5b/5c/5d), breaks Rust<->Python parity, "
            "exceeds 512 KiB Rust L2 SRAM or 2,000 LOC monitor.py budgets, regresses M6 recall/BTFR/energy, or fails brand-new "
            "SHA-256-disjoint Law 5e unseen probes."
        ),
        "metrics_targeted": ["CPDR", "BTFR", "CUEE", "AERS", "BEEP", "FRLA", "PRVS", "ZREG"],
    })

    tracker.update_agent("Independent Red-Team", status="DONE")
    tracker.update_agent("Rust Core & Python Mesh", status="ACTIVE")
    tracker.update_state(
        current_phase="Phase 11 · Blue-Team H13 Fifth-Order Root-Cause Remediation (RC-34..RC-36)",
    )
    tracker.append_event(
        "REDTEAM_LAW5D_REJECT",
        "Independent Red-Team Auditor",
        "Law 5d Unseen Audit (Round 5) verified 90/90 EQ parity and all 33 prior RCs closed on direct paths, but returned REJECT on 3 surgical fifth-order root causes (RC-34..RC-36; 9/12 pass, 0 SHA-256 overlap across 104 prior digests). H12 marked REVISED; H13 registered with H0.",
    )
    print("Recorded H12 REVISED and registered H13 TESTING.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
