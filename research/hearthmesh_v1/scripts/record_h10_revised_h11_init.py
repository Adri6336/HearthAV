#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5b Red-Team REJECT on H10 (REVISED) and register falsifiable H11 before code edits."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import research_tracker_mesh as tracker


def main() -> int:
    rt5b_path = tracker.RESEARCH_ROOT / "redteam" / "rt_law5b_results.json"
    rt5b = json.loads(rt5b_path.read_text(encoding="utf-8"))

    tracker.upsert_hypothesis({
        "id": "H10",
        "status": "REVISED",
        "conclusion": (
            "REVISED following Law 5b Independent Read-Only Red-Team Unseen Generalization Audit (Round 3, Verdict: REJECT). "
            "H10 achieved 100% Round 1+2 closure (28/28 Law 4 + 18/18 Law 5 PASS) and 100% Rust<->Python algorithmic parity "
            "(62/62 EQ across Rounds 1-3). However, 16 brand-new SHA-256-disjoint Law 5b probes (0 overlap across 72 prior digests) "
            "exposed 6 third-order root causes (RC-22..RC-27: 1 CRITICAL, 4 HIGH, 1 MEDIUM; 9/16 PASS, 7/16 FAIL): "
            "RC-22 same-plane expired-slot revival shattering MAX_SLOTS_PER_PLANE=6 to 16/16 + enforce_plane_quota weak-move priority inversion; "
            "RC-23 hearthd Kind::Exec-only filter discarding verified gnome-shell Esys provenance on non-Exec cards; "
            "RC-24 cold(192) vs pid_index_cold(512) stripping is_synthetic=true + 32-bit start_ns truncation collision (4.295s); "
            "RC-25 third_plane_compromise omitting is_new_plane causing false R3 on 2-plane benign firefox/borg; "
            "RC-26 post-R5 hard_integrity_frozen split-brain resuming Pipeline/Profile/HearthImmune while Mesh stays frozen; "
            "RC-27 resolve_entity_key/merge_entity_into dropping src.last_seen_ns enabling backward-timestamp resurrection of dead evidence. "
            "Escalating to H11 third-order root-cause remediation."
        ),
        "redteam_round3": {
            "verdict": rt5b.get("verdict", "REJECT"),
            "law4_confirmed": "28/28 PASS (28/28 EQ)",
            "law5_confirmed": "18/18 PASS (18/18 EQ)",
            "law5b_passed": rt5b.get("passed", 9),
            "law5b_total": rt5b.get("total", 16),
            "parity": "62/62 EQ (0 divergences)",
            "sha256_overlap": rt5b.get("disjointness", {}).get("overlap_count", 0),
            "root_causes": 6,
        },
    })

    tracker.upsert_hypothesis({
        "id": "H11",
        "title": "Third-Order Root-Cause Remediation of Law 5b Findings (RC-22..RC-27) & Final Hardening",
        "status": "TESTING",
        "statement": (
            "Clearing expired CauseSlots prior to canonical MAX_SLOTS_PER_PLANE=6 insertion and gating cross-plane moves on "
            "e_clamped > dest_victim_eff (RC-22), caching Kind::Exec verified provenance in bounded exec_roles via "
            "register_exec_role() in hearthd/MeshEngine (RC-23), structurally tagging full-64-bit SplitMix64 synthetic PID keys "
            "with pid_index_latch pruning on bare-PID reset (RC-24), requiring is_new_plane on third_plane_compromise (RC-25), "
            "gating Pipeline/Profile/HearthImmune recovery strictly on !mesh.learning_frozen (RC-26), and enforcing monotonic "
            "merge_ts = max(raw_ts, src.last_seen_ns, dst.last_seen_ns) in merge_entity_into (RC-27) will pass 28/28 Law 4 + "
            "18/18 Law 5 + 16/16 Law 5b probes (62/62 PASS, 62/62 EQ parity), preserve 100.00% M6 score and <=512 KiB RAM, "
            "and achieve UNCONDITIONAL ACCEPT in an independent Law 5c unseen generalization audit."
        ),
        "null_hypothesis": (
            "H0: H11 remediation either fails any of the 62 prior Red-Team probes, breaks Rust<->Python parity, exceeds "
            "512 KiB Rust L2 SRAM or 2,000 LOC monitor.py budgets, regresses M6 recall/BTFR/energy, or fails brand-new "
            "SHA-256-disjoint Law 5c unseen probes."
        ),
        "metrics_targeted": ["CPDR", "BTFR", "CUEE", "AERS", "BEEP", "FRLA", "PRVS", "ZREG"],
    })

    tracker.update_agent("Independent Red-Team", status="DONE")
    tracker.update_agent("Rust Core & Python Mesh", status="ACTIVE")
    tracker.update_state(
        current_phase="Phase 9 · Blue-Team H11 Third-Order Root-Cause Remediation (RC-22..RC-27)",
    )
    tracker.append_event(
        "REDTEAM_LAW5B_REJECT",
        "Independent Red-Team Auditor",
        "Law 5b Unseen Audit (Round 3) confirmed 46/46 Round 1+2 closure and 62/62 EQ parity, but returned REJECT on 6 third-order root causes (RC-22..RC-27; 9/16 pass, 0 SHA-256 overlap across 72 prior digests). H10 marked REVISED; H11 registered with H0.",
    )
    print("Recorded H10 REVISED and registered H11 TESTING.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
