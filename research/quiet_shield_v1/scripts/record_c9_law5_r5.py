#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5 R5 Audit (REVISE, 22/24 prior RCs closed, RC-25 & RC-26 in defenses.rs)
into the live Session 9 GTK tracker, marking H10 REVISED and opening H11."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_qs as tr  # noqa: E402

RT5R5 = SCRIPT_DIR.parent / "redteam" / "rt_law5_r5_report.json"


def main() -> int:
    rt = json.loads(RT5R5.read_text(encoding="utf-8"))
    new_rcs = [rc["id"] for rc in rt.get("new_root_causes", [])]

    tr.upsert_hypothesis({
        "id": "H10",
        "status": "REVISED",
        "conclusion": (
            "REVISED after Law 5 R5 Audit (verdict=REVISE, 0/336 SHA-256 overlap): "
            "22/24 prior root causes CLOSED (RC-22 & RC-23 fully closed against live Rust request_verified ECONNRESET, "
            "14/14 parser/FS checks passed, 5/5 unseen benign twins passed, zero regressions across 1B-1E), "
            "while live unprivileged CLONE_NEWUSER|CLONE_NEWNS bind-mount exploits uncovered RC-25 (omitted "
            "m.ino()==map_inode && m.dev()==map_dev) and RC-26 (missing /proc/{pid}/ns/user equality check in defenses.rs). "
            "Superseded by H11."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H11",
        "cycle": "S9-C9",
        "title": "Close User-Namespace DSO Bind-Mount Spoofing (RC-25 & RC-26) for Unconditional ACCEPT",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/quiet-shield-v1",
        "status": "ACTIVE",
        "problem": (
            f"Law 5 R5 (16 unseen probes, 0/336 overlap) closed 22/24 prior RCs and proved 2 live "
            f"CLONE_NEWUSER|CLONE_NEWNS bind-mount attacks ({', '.join(new_rcs)}) against defenses.rs."
        ),
        "hypothesis": (
            "Parsing column 4 hex major:minor dev + inode in split_maps_fields(), enforcing exact m.ino()==map_inode && "
            "m.dev()==map_dev && m.nlink()==1 in is_allowed_desktop_native_lib(), and enforcing /proc/{pid}/ns/user == "
            "/proc/self/ns/user across defenses.rs and hearth_immune_ipc.py closes all 26/26 RCs (RC-01..RC-26) "
            "with 0% benign desktop impact and earns unconditional ACCEPT on Law 5 R6."
        ),
        "null_hypothesis": (
            "Exact (dev, ino) or /proc/{pid}/ns/user verification breaks live dlopen benign twins, fails Clippy/Rustdoc, "
            "or fails Law 5 R6."
        ),
        "acceptance_criteria": (
            "26/26 prior RCs CLOSED; Law 5 R6 unseen generalization audit returns unconditional ACCEPT with 0 broken probes "
            "and 0/352+ SHA-256 overlap; M6 KVM == 100.00% (BTFR=0.00%); 486+ Rust/Clang-18 PASS; gen_docs --check EXIT 0."
        ),
        "mechanism": "Pure safe linux_makedev + exact (dev, ino, nlink==1) + same_user_namespace(pid) in defenses.rs & hearth_immune_ipc.py.",
        "vm_evidence": {
            "law5_r5_verdict": rt.get("verdict"),
            "prior_rcs_closed": "22/24",
            "probes_defended": rt.get("probes_defended"),
            "probes_broken": rt.get("probes_broken"),
            "sha256_overlap_vs_336": rt.get("sha256_overlap_with_prior_336"),
            "new_root_causes": new_rcs,
        },
        "conclusion": "ACTIVE: Applying RC-25 & RC-26 fixes and verifying 16/16 Law 5 R5 probes.",
    })

    tr.update_agent(
        "Independent Red-Team Reviewer",
        status="DONE",
        focus="Law 5 R5 complete: REVISE (22/24 prior RCs closed, 14/16 unseen probes held, 5/5 twins pass, RC-25 & RC-26 found, 0/336 overlap)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Closing RC-25 & RC-26 (userns + exact dev/ino binding) for H11",
    )
    tr.update_state(
        current_phase="Phase 5 · Law 5 R5 Closed 22/24 RCs & Found Userns DSO Spoofing (RC-25, RC-26) -> Executing H11",
    )
    tr.append_event(
        "REDTEAM_LAW5_R5",
        "Independent Red-Team Reviewer",
        "Law 5 R5 Verdict: REVISE on 317774e (22/24 prior RCs CLOSED, 14/16 unseen probes held, 5/5 benign twins pass, 0/336 SHA-256 overlap, RC-25 & RC-26 in defenses.rs). H10 REVISED; H11 opened.",
        details={"verdict": rt.get("verdict"), "new_root_causes": new_rcs},
    )
    tr.rebuild_notebook()
    print("Recorded Law 5 R5 REVISE and opened H11.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
