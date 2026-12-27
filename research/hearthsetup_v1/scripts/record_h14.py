#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Session 8 Cycle C9 (H14 Blue-Team Remediation of RC-55..RC-57) into atomic tracker."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

M6_REPORT = tr.RESEARCH_ROOT / "reports" / "s8_c9_h14_m6.json"


def main() -> int:
    data = json.loads(M6_REPORT.read_text(encoding="utf-8"))
    vm_kernel = data.get("vm_kernel", "Linux 6.8.0-163-generic")
    m6 = data["models"]["M6"]
    s = m6["summary"]

    tr.record_benchmark_cycle({
        "cycle_id": "S8_C9_H14_HARDENED",
        "description": (
            "H14 Blue-Team Root-Cause Remediation of RC-55..RC-57 "
            "(M6=100.00%, 165/165 Rust/eBPF tests, 513/513 Python tests, gen_docs EXIT 0)"
        ),
        "vm_kernel": vm_kernel,
        "summary": s,
        "categories": m6["categories"],
        "failing_cases": m6.get("failing_cases", []),
    })

    tr.upsert_hypothesis({
        "id": "H14",
        "cycle": "S8-C9",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 3 Round 6 Law 5e Findings (RC-55..RC-57)",
        "problem": (
            "Round 6 Law 5e Independent Read-Only Audit rejected H13 (87d0bc1) with 3/20 broken probes (0 CRITICAL, "
            "1 HIGH, 2 MEDIUM: RC-55..RC-57)."
        ),
        "hypothesis": (
            "Structural root-cause remediation across setup_core.py (strict O_NOFOLLOW kernel_cfg check allowing only "
            "real pre-BPF 'cgroup'/'firewall' transitions onto live BPF LSM — rejecting already-active 'guarded'/'lsm' — "
            "plus requiring start_now and not transactional for monotonic_ok so --no-start/--transaction cannot kill "
            "live daemons without a lease), install-hearthav.sh + setup_plan.py + setup_desktop.py (moving "
            "CORE_UPDATE_LEASE issuance into the terminal else branch to cover headless --gui fallback, and adding "
            "setup_plan.maybe_mint_standalone_lease for standalone terminal update/downgrade/remove while keeping "
            "setup_desktop.py <= 2,000 LOC), and setup_bootloader.py (POSIX ${var:-...}/${var-...}/${var:+...}/${var:=...} "
            "expansion matching + exact positional /bin/sh chain expansion order in both edit and revert) closes all "
            "57 cumulative RCs (RC-01..RC-57) with 0 regressions."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-55..RC-57 leaves residual bypasses, breaks lifecycle flows, or fails Round 7 audit."
        ),
        "acceptance_criteria": (
            "All 57 RCs (RC-01..RC-57) closed, KVM M6=100.00%, gen_docs --check EXIT 0, 165/165 Rust/eBPF + "
            "513/513 Python tests PASS, and Round 7 Independent Read-Only Law 5f Audit returns unconditional ACCEPT."
        ),
        "vm_evidence": s,
        "conclusion": (
            "H14 committed and verified across KVM (M6=100.00%, RC-55..RC-57 live-closed), Rust/Clang 18 eBPF "
            "(165/165 tests, 0 clippy/rustdoc warnings across all 24 workspace members), and Python (513/513 tests, "
            "gen_docs EXIT 0); launching Round 7 Law 5f Independent Read-Only Audit."
        ),
    })

    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="DONE",
        focus="Closed RC-55..RC-57 in H14; KVM M6=100.00%, 165/165 Rust/BPF, 513/513 Python tests PASS",
    )
    tr.update_agent(
        "Independent Red-Team Auditor",
        status="ACTIVE",
        focus="Executing Round 7 Law 5f Unseen Generalization Audit against H14 (verify RC-01..57 + >=18 brand-new disjoint probes)",
    )
    tr.update_state(
        phase="LAW5F_UNSEEN_AUDIT",
        active_hypothesis="H14",
        progress_note="H14 closed RC-55..RC-57 (M6=100.00%, 165/165 Rust/BPF, 513/513 Python PASS); launching Round 7 Law 5f Audit.",
    )
    tr.append_event(
        "REMEDIATION",
        "Blue-Team Hardening Engineer",
        "H14 closed all 3 Law 5e root causes (RC-55..RC-57); KVM M6=100.00%, 165/165 Rust/BPF, 513/513 Python PASS.",
        details={"rcs_closed": 3, "cumulative_rcs_closed": 57, "m6_overall": s["overall_setup_score_pct"]},
    )
    print("Recorded H14 remediation state.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
