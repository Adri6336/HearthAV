#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Session 8 Cycle C11 (H16 Blue-Team Remediation of RC-60..RC-62) into atomic tracker."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

M6_REPORT = tr.RESEARCH_ROOT / "reports" / "s8_c11_h16_m6.json"


def main() -> int:
    data = json.loads(M6_REPORT.read_text(encoding="utf-8"))
    vm_kernel = data.get("vm_kernel", "Linux 6.8.0-163-generic")
    m6 = data["models"]["M6"]
    s = m6["summary"]

    tr.record_benchmark_cycle({
        "cycle_id": "S8_C11_H16_HARDENED",
        "description": (
            "H16 Blue-Team Root-Cause Remediation of RC-60..RC-62 "
            "(M6=100.00%, 165/165 Rust/eBPF tests, 515/515 Python tests, gen_docs EXIT 0)"
        ),
        "vm_kernel": vm_kernel,
        "summary": s,
        "categories": m6["categories"],
        "failing_cases": m6.get("failing_cases", []),
    })

    tr.upsert_hypothesis({
        "id": "H16",
        "cycle": "S8-C11",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 3 Round 8 Law 5g Findings (RC-60..RC-62)",
        "problem": (
            "Round 8 Law 5g Independent Read-Only Audit rejected H15 (5a0ddbd) with 3/20 broken probes (0 CRITICAL, "
            "1 HIGH, 2 MEDIUM: RC-60..RC-62)."
        ),
        "hypothesis": (
            "Remediating RC-60 (binding validated /proc/sys/kernel/random/boot_id UUID into the canonical HMAC-SHA256 "
            "payload across setup_selfprotect.py, setup_core.py, setup_plan.py, and install-hearthav.sh to eliminate "
            "cross-reboot lease replay), RC-61 (replacing Windows subprocess.list2cmdline with POSIX shlex.quote and "
            "hardcoded sudo with _authorization(guide) in setup_desktop._remove_offline_companions while staying at "
            "1,999 <= 2,000 LOC), and RC-62 (supporting export GRUB_CMDLINE_LINUX*= in _GRUB_KEY_RE, failing closed on "
            "cross-variable GRUB_CMDLINE_LINUX* references, and rejecting embedded/quoted non-standalone self-references "
            "in setup_bootloader.py) closes all 62 cumulative RCs (RC-01..RC-62) with 0 regressions."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-60..RC-62 leaves residual bypasses, breaks tests, or fails Round 9 Law 5h audit."
        ),
        "acceptance_criteria": (
            "All 62 RCs (RC-01..RC-62) closed, KVM M6=100.00%, gen_docs --check EXIT 0, 165/165 Rust/eBPF + "
            "515/515 Python tests PASS, and Round 9 Independent Read-Only Law 5h Audit returns unconditional ACCEPT."
        ),
        "vm_evidence": s,
        "conclusion": (
            "H16 committed and verified across KVM (M6=100.00%, RC-60..RC-62 live-closed), Rust/Clang 18 eBPF "
            "(165/165 tests, 0 clippy/rustdoc warnings across all 24 workspace members), and Python (515/515 tests, "
            "gen_docs EXIT 0); launching Round 9 Law 5h Independent Read-Only Audit."
        ),
    })

    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="DONE",
        focus="Closed RC-60..RC-62 in H16; KVM M6=100.00%, 165/165 Rust/BPF, 515/515 Python tests PASS",
    )
    tr.update_agent(
        "Independent Red-Team Auditor",
        status="ACTIVE",
        focus="Executing Round 9 Law 5h Unseen Generalization Audit against H16 (verify RC-01..62 + >=18 brand-new disjoint probes)",
    )
    tr.update_state(
        phase="LAW5H_UNSEEN_AUDIT",
        active_hypothesis="H16",
        progress_note="H16 closed RC-60..RC-62 (M6=100.00%, 165/165 Rust/BPF, 515/515 Python PASS); launching Round 9 Law 5h Audit.",
    )
    tr.append_event(
        "REMEDIATION",
        "Blue-Team Hardening Engineer",
        "H16 closed all 3 Law 5g root causes (RC-60..RC-62); KVM M6=100.00%, 165/165 Rust/BPF, 515/515 Python PASS.",
        details={"rcs_closed": 3, "cumulative_rcs_closed": 62, "m6_overall": s["overall_setup_score_pct"]},
    )
    print("Recorded H16 remediation state.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
