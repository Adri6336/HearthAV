#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5 R4 Audit (REVISE, 20/22 prior RCs closed, 2 final edge-case RCs RC-23 & RC-24)
into the live Session 9 GTK tracker, marking H9 REVISED and opening H10."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_qs as tr  # noqa: E402

RT5R4 = SCRIPT_DIR.parent / "redteam" / "rt_law5_r4_report.json"


def main() -> int:
    rt = json.loads(RT5R4.read_text(encoding="utf-8"))
    new_rcs = [rc["id"] for rc in rt.get("new_root_causes", [])]

    tr.upsert_hypothesis({
        "id": "H9",
        "status": "REVISED",
        "conclusion": (
            "REVISED after Law 5 R4 Audit (verdict=REVISE, 0/318 SHA-256 overlap): "
            "20/22 prior root causes verified CLOSED (including RC-13/RC-19 cross-process & restart replay "
            "and RC-18/RC-21 --no-sysctl), 5/5 unseen benign twins passed (including all 4 desktop native .so libs), "
            "while 2 razor-sharp kernel edge cases were caught live: RC-24 (/proc/pid/maps whitespace truncation "
            "allowing 'libhi_core.so evil.so') and RC-23 (send_wall_cue_ipc swallowing ECONNRESET/timeout as True). "
            "Superseded by H10."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H10",
        "cycle": "S9-C8",
        "title": "Final Edge-Case Closure (RC-23 & RC-24) & Law 5 R5 Unconditional ACCEPT",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/quiet-shield-v1",
        "status": "ACTIVE",
        "problem": (
            f"Law 5 R4 (18 brand-new unseen probes, 0/318 SHA-256 overlap) closed 20/22 prior RCs and caught "
            f"2 final edge-case defects ({', '.join(new_rcs)}): RC-24 [HIGH] maps whitespace truncation & "
            f"RC-23 [MED] send_wall_cue_ipc ECONNRESET/timeout fail-open."
        ),
        "hypothesis": (
            "Parsing the full unsplit pathname + inode column in defenses.rs with exact inode + nlink==1 verification "
            "(RC-24) and failing closed on ECONNRESET/OSError/timeout in hearth_mesh.send_wall_cue_ipc() (RC-23) "
            "closes all 24/24 RCs (RC-01..RC-24) and earns unconditional ACCEPT on Law 5 R5."
        ),
        "null_hypothesis": (
            "Closing RC-23 & RC-24 introduces any regression or fails an unseen Law 5 R5 probe."
        ),
        "acceptance_criteria": (
            "24/24 prior RCs CLOSED; Law 5 R5 unseen generalization audit returns unconditional ACCEPT with 0 broken probes "
            "and 0/336+ SHA-256 overlap; M6 KVM == 100.00% (BTFR=0.00%); 486+ Rust/Clang-18 PASS; gen_docs --check EXIT 0."
        ),
        "mechanism": "2-file surgical fix in defenses.rs (split_maps_fields + inode/nlink check) and hearth_mesh.py (fail-closed select/recv).",
        "vm_evidence": {
            "law5_r4_verdict": rt.get("verdict"),
            "prior_rcs_closed": "20/22",
            "probes_defended": rt.get("probes_defended"),
            "probes_broken": rt.get("probes_broken"),
            "sha256_overlap_vs_318": rt.get("sha256_overlap_with_prior_318"),
            "new_root_causes": new_rcs,
        },
        "conclusion": "ACTIVE: Applying RC-23 & RC-24 fixes and verifying 18/18 Law 5 R4 probes.",
    })

    tr.update_agent(
        "Independent Red-Team Reviewer",
        status="DONE",
        focus="Law 5 R4 complete: REVISE (20/22 prior RCs closed, 16/18 unseen probes held, 5/5 twins pass, RC-23 & RC-24 found, 0/318 overlap)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Closing final 2 edge-case RCs (RC-23 & RC-24) for H10",
    )
    tr.update_state(
        current_phase="Phase 5 · Law 5 R4 Closed 20/22 RCs & Caught 2 Edge Cases (RC-23, RC-24) -> Executing H10",
    )
    tr.append_event(
        "REDTEAM_LAW5_R4",
        "Independent Red-Team Reviewer",
        "Law 5 R4 Verdict: REVISE on 41b1a07 (20/22 prior RCs CLOSED, 16/18 unseen probes held, 5/5 benign twins pass, 0/318 SHA-256 overlap, 2 final RCs RC-23 & RC-24). H9 REVISED; H10 opened.",
        details={"verdict": rt.get("verdict"), "new_root_causes": new_rcs},
    )
    tr.rebuild_notebook()
    print("Recorded Law 5 R4 REVISE and opened H10.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
