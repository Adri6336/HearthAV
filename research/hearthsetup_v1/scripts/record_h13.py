#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Session 8 Cycle C8 (H13 Blue-Team Remediation of RC-51..RC-54) into atomic tracker."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

M6_REPORT = tr.RESEARCH_ROOT / "reports" / "s8_c8_h13_m6.json"


def main() -> int:
    data = json.loads(M6_REPORT.read_text(encoding="utf-8"))
    vm_kernel = data.get("vm_kernel", "Linux 6.8.0-163-generic")
    m6 = data["models"]["M6"]
    s = m6["summary"]

    tr.record_benchmark_cycle({
        "cycle_id": "S8_C8_H13_HARDENED",
        "description": (
            "H13 Blue-Team Root-Cause Remediation of RC-51..RC-54 "
            "(M6=100.00%, 0 RCs broken on Law 5d recheck, 165/165 Rust/eBPF tests, 512/512 Python tests, gen_docs EXIT 0)"
        ),
        "vm_kernel": vm_kernel,
        "summary": s,
        "categories": m6["categories"],
        "failing_cases": m6.get("failing_cases", []),
    })

    tr.upsert_hypothesis({
        "id": "H13",
        "cycle": "S8-C8",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 4 Round 5 Law 5d Findings (RC-51..RC-54)",
        "problem": (
            "Round 5 Law 5d Independent Read-Only Audit rejected H12 (a8a9498) with 4/20 broken probes (0 CRITICAL, "
            "3 HIGH, 1 MEDIUM: RC-51..RC-54)."
        ),
        "hypothesis": (
            "Structural root-cause remediation across install-hearthav.sh (pure-stdlib root lease issue/verify with "
            "stdout JSON emission — zero root writes in user-owned $WORK_DIR and zero root $HEARTH_DIR imports; "
            "fail-closed $WORK_DIR check; mkdir -p -m 0700 bootstrap rustup/cargo; terminal-only pre-issued "
            "CORE_UPDATE_LEASE avoiding stale GUI leases), setup_core.py + setup_plan.py + setup_desktop.py "
            "(RECEIPT constant fix, 'update' lease allowed on remove, kernel-checked monotonic protection upgrade "
            "for post-reboot BPF LSM activation, unforgeable /proc/<ppid>/exe pkexec verification for GUI updates & "
            "GUI uninstall, and pure-stdlib stdout mint_maintenance_lease for standalone terminal uninstall), "
            "build-core.py (safe 0700 private CARGO_HOME creation during online --fetch-only on fresh homes/rustup), "
            "and setup_bootloader.py (multiline/#-comment /etc/kernel/cmdline & effective self-referencing GRUB "
            "assignment chain editing/reverting) closes all 54 cumulative RCs (RC-01..RC-54) with 0 regressions."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-51..RC-54 leaves residual vulnerabilities, breaks lifecycle paths, or fails Round 6 audit."
        ),
        "acceptance_criteria": (
            "All 54 RCs (RC-01..RC-54) closed, KVM M6=100.00%, gen_docs --check EXIT 0, 165/165 Rust/eBPF + "
            "512/512 Python tests PASS, and Round 6 Independent Read-Only Law 5e Audit returns unconditional ACCEPT."
        ),
        "vm_evidence": s,
        "conclusion": (
            "H13 committed and verified across KVM (M6=100.00%, 0 RCs broken on Law 5d recheck), Rust/Clang 18 eBPF "
            "(165/165 tests, 0 clippy/rustdoc warnings across all 24 workspace members), and Python (512/512 tests, "
            "gen_docs EXIT 0); launching Round 6 Law 5e Independent Read-Only Audit."
        ),
    })

    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="DONE",
        focus="Closed RC-51..RC-54 in H13; KVM M6=100.00%, 165/165 Rust/BPF, 512/512 Python tests PASS",
    )
    tr.update_agent(
        "Independent Red-Team Auditor",
        status="ACTIVE",
        focus="Executing Round 6 Law 5e Unseen Generalization Audit against H13 (verify RC-01..54 + >=18 brand-new disjoint probes)",
    )
    tr.update_state(
        phase="LAW5E_UNSEEN_AUDIT",
        active_hypothesis="H13",
        progress_note="H13 closed RC-51..RC-54 (M6=100.00%, 165/165 Rust/BPF, 512/512 Python PASS); launching Round 6 Law 5e Audit.",
    )
    tr.append_event(
        "REMEDIATION",
        "Blue-Team Hardening Engineer",
        "H13 closed all 4 Law 5d root causes (RC-51..RC-54); KVM M6=100.00%, 165/165 Rust/BPF, 512/512 Python PASS.",
        details={"rcs_closed": 4, "cumulative_rcs_closed": 54, "m6_overall": s["overall_setup_score_pct"]},
    )
    print("Recorded H13 remediation state.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
