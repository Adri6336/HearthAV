#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5 R6 Audit (REVISE, 26/26 prior RCs CLOSED, 1 final fail-open RC-27)
into the live Session 9 GTK tracker, marking H11 REVISED and opening H12."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_qs as tr  # noqa: E402

RT5R6 = SCRIPT_DIR.parent / "redteam" / "rt_law5_r6_report.json"


def main() -> int:
    rt = json.loads(RT5R6.read_text(encoding="utf-8"))
    new_rcs = [rc["id"] for rc in rt.get("new_root_causes", [])]

    tr.upsert_hypothesis({
        "id": "H11",
        "status": "REVISED",
        "conclusion": (
            "REVISED after Law 5 R6 Audit (verdict=REVISE, 0/352 SHA-256 overlap): "
            "ALL 26/26 prior root causes CLOSED (RC-01..RC-26 including live CLONE_NEWUSER|CLONE_NEWNS "
            "bind-mounts across Rust defenses.rs, Python hearth_immune_ipc, and self_identity; 8/8 linux_makedev "
            "bit parity; 5/5 unseen benign twins), while 1 final medium fail-open parser edge case (RC-27: "
            "maps_has_untrusted_exec_for skipping malformed dev/inode lines via else { continue; } and accepting b'') "
            "was caught. Superseded by H12."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H12",
        "cycle": "S9-C10",
        "title": "Fail-Closed /proc/pid/maps Line Parsing (RC-27) & Final Law 5 R7 Unconditional ACCEPT",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/quiet-shield-v1",
        "status": "ACTIVE",
        "problem": (
            f"Law 5 R6 (14 unseen probes, 0/352 overlap) closed 26/26 prior RCs and caught 1 final "
            f"fail-open parser edge case ({', '.join(new_rcs)}): malformed /proc/pid/maps lines or b'' returning false."
        ),
        "hypothesis": (
            "Failing closed (return true) in maps_has_untrusted_exec_for() on empty maps or any unparseable "
            "split_maps_fields() line (plus ns/user parity in self_identity.is_hearthav_scan_process) closes all "
            "27/27 RCs (RC-01..RC-27) with 0% benign desktop impact and achieves unconditional ACCEPT on Law 5 R7."
        ),
        "null_hypothesis": (
            "Failing closed on unparseable /proc/pid/maps lines breaks valid Linux maps or fails Law 5 R7."
        ),
        "acceptance_criteria": (
            "27/27 prior RCs CLOSED; Law 5 R7 unseen generalization audit returns unconditional ACCEPT with 0 broken probes "
            "and 0/366+ SHA-256 overlap; M6 KVM == 100.00% (BTFR=0.00%); 486+ Rust/Clang-18 PASS; gen_docs --check EXIT 0."
        ),
        "mechanism": "5-line fail-closed fix in defenses.rs:maps_has_untrusted_exec_for() + ns/user symmetry in self_identity.py.",
        "vm_evidence": {
            "law5_r6_verdict": rt.get("verdict"),
            "prior_rcs_closed": "26/26",
            "probes_defended": rt.get("probes_defended"),
            "probes_broken": rt.get("probes_broken"),
            "sha256_overlap_vs_352": rt.get("sha256_overlap_with_prior_352"),
            "new_root_causes": new_rcs,
        },
        "conclusion": "ACTIVE: Applying RC-27 fix and verifying 14/14 Law 5 R6 probes.",
    })

    tr.update_agent(
        "Independent Red-Team Reviewer",
        status="DONE",
        focus="Law 5 R6 complete: REVISE (26/26 prior RCs CLOSED, 13/14 unseen probes held, 5/5 twins pass, 1 final RC-27, 0/352 overlap)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Closing final fail-open RC-27 in defenses.rs for H12",
    )
    tr.update_state(
        current_phase="Phase 5 · Law 5 R6 Closed 26/26 RCs & Caught 1 Final Fail-Open Edge Case (RC-27) -> Executing H12",
    )
    tr.append_event(
        "REDTEAM_LAW5_R6",
        "Independent Red-Team Reviewer",
        "Law 5 R6 Verdict: REVISE on cad21b9 (26/26 prior RCs CLOSED, 13/14 unseen probes held, 5/5 benign twins pass, 0/352 SHA-256 overlap, 1 final MEDIUM RC-27). H11 REVISED; H12 opened.",
        details={"verdict": rt.get("verdict"), "new_root_causes": new_rcs},
    )
    tr.rebuild_notebook()
    print("Recorded Law 5 R6 REVISE and opened H12.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
