#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5 Red-Team REJECT on H9 (REVISED) and register falsifiable H10 before code edits."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import research_tracker_mesh as tracker


def main() -> int:
    rt5_path = tracker.RESEARCH_ROOT / "redteam" / "rt_law5_results.json"
    rt5 = json.loads(rt5_path.read_text(encoding="utf-8"))

    tracker.upsert_hypothesis({
        "id": "H9",
        "status": "REVISED",
        "conclusion": (
            "REVISED following Law 5 Independent Read-Only Red-Team Unseen Generalization Audit (Round 2, Verdict: REJECT). "
            "Round 1 Law 4 closure confirmed (28/28 PASS, 28/28 Rust<->Python EQ parity); however, 18 brand-new SHA-256-disjoint "
            "Law 5 probes (0 overlap across 54 prior digests) exposed 9 second-order root causes (RC-13..RC-21: 2 CRITICAL, 4 HIGH, "
            "3 MEDIUM; 3/18 PASS [Strict benign twins], 15/18 FAIL): "
            "RC-13 full cause_ring fallback disabling dedup to R4; RC-14 unbounded pid_index_latch leak (>256) & smallest-PID parity split; "
            "RC-15 target-file vs exec-binary provenance Esys spoof in service.rs & dispatch_monitor_signal (+ bool pid=True); "
            "RC-16 single-backup pre_dom_* phantom plane rollback & f32 PlaneEvidence parity splits; "
            "RC-17 live obs_has_role keeping benign discounts active on compromised 3-plane dpkg & JIT Firefox; "
            "RC-18 stale is_active() blinding MemInspect & spuriously firing ImmunePreShadow after 30d decay; "
            "RC-19 resume_learning() wiping hard_integrity_frozen & u64::MAX freeze saturation parity split; "
            "RC-20 merge_entity_into phantom tactic/dropped causes, Spawn fake tactics, PriorityBridgeTable tie-break split, & behavior.py cued-PID truncation; "
            "RC-21 independent normal+emergency Battery buckets sustaining 31.3 wakes/min (>21/min ceiling). "
            "Escalating to H10 unified cause-sourced f64 architecture & full root-cause remediation."
        ),
        "redteam_round2": {
            "verdict": rt5.get("verdict", "REJECT"),
            "law4_confirmed": "28/28 PASS (28/28 EQ)",
            "law5_passed": rt5.get("passed", 3),
            "law5_total": rt5.get("total", 18),
            "sha256_overlap": rt5.get("disjointness", {}).get("overlap_count", 0),
            "root_causes": 9,
        },
    })

    tracker.upsert_hypothesis({
        "id": "H10",
        "title": "Unified Exact-f64 Cause-Sourced OP-eFuse & Full Law 5 Second-Order Remediation (RC-13..RC-21)",
        "status": "TESTING",
        "statement": (
            "Unifying keyed evidence directly inside the exact-f64 16-slot CauseSlot ledger with a per-plane slot quota (<=6) "
            "and fail-closed admission (eliminating single-backup pre_dom_* ghosts, f32/f64 drift, and full-ring dedup bypass), "
            "replacing stale event_count checks with live analytical plane_effective_e(now_ns) > 1.15, enforcing a single bounded "
            "priority-ordered pid_index_latch (<=256, <=16/lineage), guarding verified_pkg_path strictly to Kind::Exec and process-scoped "
            "subjects (rejecting bool PIDs), breaking benign-role discounts on 3-plane e>=3.5 compromises and extreme e>=7.0 memory "
            "findings, protecting hard_integrity_frozen inside resume_learning() with overflow-free loss_started_ns, preserving exact "
            "tactics/causes in merge_entity_into/Spawn + deterministic key tie-breaking + truncation-safe behavior.cue_pid, and unifying "
            "Battery normal+emergency wakeup metering under a single 0.35/s (21/min) pool with emergency floor will pass 28/28 Law 4 "
            "probes, 18/18 Law 5 probes, 100.00% M6 benchmarks, <=512 KiB fixed Rust RAM, 100% Rust<->Python parity, and pass an "
            "independent Law 5b unseen generalization audit with UNCONDITIONAL ACCEPT."
        ),
        "null_hypothesis": (
            "H0: H10 remediation either fails any Law 4 (28) or Law 5 (18) probe, introduces Rust<->Python divergence, regresses "
            "M6 recall/BTFR/energy/RAM (<=512 KiB) or monitor.py LOC (<=2,000), or fails brand-new SHA-256-disjoint Law 5b unseen probes."
        ),
        "metrics_targeted": ["CPDR", "BTFR", "CUEE", "AERS", "BEEP", "FRLA", "PRVS", "ZREG"],
    })

    tracker.update_agent("Independent Red-Team", status="DONE")
    tracker.update_agent("Rust Core & Python Mesh", status="ACTIVE")
    tracker.update_state(
        current_phase="Phase 7 · Blue-Team H10 Unified Exact-f64 Cause-Sourced Remediation (RC-13..RC-21)",
    )
    tracker.append_event(
        "REDTEAM_LAW5_REJECT",
        "Independent Red-Team Auditor",
        "Law 5 Unseen Audit (Round 2) confirmed 28/28 Law 4 closure but returned REJECT on 18 new probes (3/18 pass, 0 SHA-256 overlap across 54 prior digests, 9 root causes RC-13..RC-21). H9 marked REVISED; H10 registered with H0.",
    )
    print("Recorded H9 REVISED and registered H10 TESTING.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
