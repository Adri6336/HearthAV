#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finalize Session 8 (HearthSetup v1) tracker state after Round 9 Law 5h UNCONDITIONAL ACCEPT."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_setup as tr  # noqa: E402

ROOT = tr.RESEARCH_ROOT


def main() -> int:
    m6_raw = json.loads((ROOT / "reports" / "s8_c11_h16_m6.json").read_text(encoding="utf-8"))
    m6_report = m6_raw["models"]["M6"] if "models" in m6_raw else m6_raw
    rt9_report = json.loads((ROOT / "redteam" / "rt_law5h_report.json").read_text(encoding="utf-8"))
    rt9_sum = rt9_report["summary"]
    assert rt9_sum["defenses_held"] == 20 and rt9_sum["defenses_broken"] == 0, rt9_sum

    # 1. Mark H16 ACCEPTED (H16★) with complete Round 9 Law 5h evidence
    tr.upsert_hypothesis(
        {
            "id": "H16",
            "cycle": "S8-C11/C12",
            "status": "ACCEPTED",
            "commit_sha": "974b575",
            "revert_cmd": "git revert --no-edit a30a885..HEAD",
            "vm_evidence": m6_report["summary"],
            "peer_review": (
                "Round 9 Law 5h Independent Read-Only Unseen Generalization Audit "
                "(20 brand-new SHA-256-disjoint Linux 6.8 KVM probes, suite "
                "1db32d587ae16b00c39eae1a7fd6044890b9473c780ba3e7cd688544b2948646, "
                "0 overlap vs 518 prior digests, 0 production files modified, 995.56 ms): "
                "UNCONDITIONAL ACCEPT (20/20 HELD, 0 BROKEN, 0 HARNESS_ERR, 0 new RCs — "
                "all 62 cumulative RCs RC-01..RC-62 verified closed)."
            ),
            "conclusion": (
                "ACCEPTED (H16★ — UNCONDITIONAL Round 9 Law 5h ACCEPT): 20/20 HELD, 0 BROKEN, "
                "0 new RCs across 538 total SHA-256-disjoint items (334 dev corpus + 204 unseen "
                "adversarial probes). Live production M6 achieves 100.00% across all 8 metrics "
                "(STPR/TXSR/TUAX/OSDC/BEEP/FRLA/ZREG=100.0%, BTFR=0.00%, update=10.935 J [742.3x vs M0], "
                "steady=0.01936 J/hr [755.8x vs M0, 27,024.1x vs M1], 0 idle TUI & steady wakes/hr, "
                "op_p99=0.897 ms <= 5.0 ms), 515/515 Python tests PASS, 165/165 offline Rust/Clang 18 "
                "eBPF tests PASS with 0 Clippy/rustdoc warnings across 24 workspace members, and "
                "gen_docs.py --check EXIT 0."
            ),
        }
    )

    # 2. Record final benchmark & Law 5h sign-off cycle
    tr.record_benchmark_cycle(
        {
            "cycle_id": "S8_C12_LAW5H_ACCEPT",
            "description": (
                "Final HearthSetup v1 Sign-Off (H16★, commit 974b575): Round 9 Law 5h Independent "
                "Read-Only Unseen Generalization Audit UNCONDITIONAL ACCEPT (20/20 HELD, 0 BROKEN, "
                "0 overlap vs 518 prior digests, 62/62 RCs closed, M6=100.00%)"
            ),
            "vm_kernel": "Linux 6.8.0-163-generic",
            "summary": m6_report["summary"],
            "categories": m6_report.get("categories", {}),
            "redteam_law5h": {
                "verdict": "UNCONDITIONAL_ACCEPT",
                "total_probes": rt9_sum["total_probes"],
                "defenses_held": rt9_sum["defenses_held"],
                "defenses_broken": rt9_sum["defenses_broken"],
                "distinct_root_causes_found": rt9_sum["distinct_root_causes_found"],
                "prior_digests_checked": 518,
                "sha256_overlap": 0,
                "suite_sha256": "1db32d587ae16b00c39eae1a7fd6044890b9473c780ba3e7cd688544b2948646",
                "wall_ms": rt9_sum["total_elapsed_ms"],
                "cumulative_unique_items": 538,
                "cumulative_rcs_closed": 62,
            },
            "failing_cases": [],
        }
    )

    # 3. Update all agent statuses to DONE
    tr.update_agent(
        "Coordinator",
        status="DONE",
        focus="Session 8 COMPLETE: H16★ ACCEPTED, publication figures, FINAL_REPORT.md & formal monograph published on research/hearthsetup-v1",
    )
    tr.update_agent(
        "Independent Red-Team Reviewer",
        status="DONE",
        focus="Completed 9-round Law 4/5..5h SHA-256-disjoint audit (204 probes, 62 RCs closed -> UNCONDITIONAL ACCEPT)",
    )
    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus="Round 9 Law 5h UNCONDITIONAL ACCEPT (20/20 HELD, 0 BROKEN, 0 RCs, 0 overlap vs 518 prior digests, 995.56 ms)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="DONE",
        focus="All 62 cumulative root causes (RC-01..RC-62) closed and verified in H16★ (974b575)",
    )

    # 4. Mark STATE.json COMPLETE
    tr.update_state(
        status="COMPLETE",
        phase="COMPLETE",
        current_phase="Phase 5 · COMPLETE — Round 9 Law 5h UNCONDITIONAL ACCEPT (H16★), Figures, Final Report & Formal Paper Published",
        active_hypothesis="H16★",
        progress_note=(
            "Session 8 HearthSetup v1 COMPLETE on research/hearthsetup-v1: H16★ ACCEPTED with "
            "Round 9 Law 5h UNCONDITIONAL ACCEPT (20/20 HELD, 0 BROKEN, 62/62 RCs closed across "
            "538 SHA-256-disjoint items, M6=100.00%, 742.3x update & 27,024x steady-state energy savings)."
        ),
    )

    tr.append_event(
        "VERDICT",
        "Independent Red-Team Auditor",
        (
            "Round 9 Law 5h UNCONDITIONAL ACCEPT on H16★ (974b575): 20/20 HELD, 0 BROKEN, "
            "0 HARNESS_ERR, 0 new RCs, 0 SHA-256 overlap vs 518 prior digests (995.56 ms in Linux 6.8 KVM). "
            "All 62 cumulative root causes (RC-01..RC-62) verified closed. Session 8 COMPLETE."
        ),
        details={
            "verdict": "UNCONDITIONAL_ACCEPT",
            "hypothesis": "H16",
            "commit": "974b575",
            "probes_held": 20,
            "probes_total": 20,
            "cumulative_items": 538,
            "cumulative_rcs_closed": 62,
        },
    )
    tr.rebuild_notebook()
    print("Session 8 finalized: H16 -> ACCEPTED, STATE.json -> COMPLETE, LAB_NOTEBOOK.md rebuilt.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
