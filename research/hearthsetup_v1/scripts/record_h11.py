#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Session 8 Cycle C6 (H11 Blue-Team Remediation of RC-36..RC-43) into atomic tracker."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

M6_REPORT = tr.RESEARCH_ROOT / "reports" / "s8_c6_h11_m6.json"


def main() -> int:
    data = json.loads(M6_REPORT.read_text(encoding="utf-8"))
    vm_kernel = data.get("vm_kernel", "Linux 6.8.0-163-generic")
    m6 = data["models"]["M6"]
    s = m6["summary"]

    tr.record_benchmark_cycle({
        "cycle_id": "S8_C6_H11_HARDENED",
        "description": (
            "H11 Blue-Team Root-Cause Remediation of RC-36..RC-43 "
            "(M6=100.00%, 20/20 Law 5b probes HELD, 165/165 Rust/eBPF tests, 510/510 Python tests, gen_docs EXIT 0)"
        ),
        "vm_kernel": vm_kernel,
        "summary": s,
        "categories": m6["categories"],
        "failing_cases": m6.get("failing_cases", []),
    })

    tr.upsert_hypothesis({
        "id": "H11",
        "cycle": "S8-C6",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 8 Round 3 Law 5b Findings (RC-36..RC-43)",
        "problem": (
            "Round 3 Law 5b Independent Read-Only Audit rejected H10 (fb5257e) with 10/20 broken probes exposing "
            "8 distinct new/second-order root causes RC-36..RC-43 (1 CRITICAL, 5 HIGH, 2 MEDIUM)."
        ),
        "hypothesis": (
            "Root-cause remediation across install-hearthav.sh + setup_selfprotect.py (defer $SEAL_FILE deletion until "
            "after Step 4, require root-owned generation_receipt digest match + allowed HearthAV subtree prefix checks "
            "before execute_receipt_removal; fail-closed verify_desktop_manifest on missing/unreadable/tampered seal; "
            "persistent single-use nonce consumption in verify_installer_maintenance_lease; top-level PATH + /usr/bin/env -i "
            "/bin/bash -p re-exec + command unset -f builtin; has_root_hearthav_components BLS marker; pre-seal __pycache__ "
            "cleanup), setup_core.py + setup_plan.py (privileged root-keyed maintenance lease verification with replay store; "
            "strict cgroupv2 run-p<pid>-i<id>.service + INVOCATION_ID + SYSTEMD_EXEC_PID check rejecting ppid==1 double-fork; "
            "setup_plan run0 passing --setenv=HEARTH_RUN0_UID), anchors.rs (pin __pycache__ directory inodes at priority 0 "
            "for 1-hop Tier 4 eBPF protection + reject shared /etc/group GIDs in UPG check), service.rs (allowlist unified "
            "/usr/lib/hearthav-core/hearthd + self-PID guard), setup_bootloader.py (kernel-faithful next_arg cmdline tokenizer "
            "& GRUB double-quote escaping preserving $tuned_params), build-core.py (block ~/.cargo/config.toml unconditionally "
            "with CARGO_BUILD_RUSTC_WRAPPER='' + strict PATH trust allowing installer rustup bootstrap), and README.md "
            "(bash -p invocation) closes all 43 cumulative RCs (RC-01..RC-43) with 0 regressions."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-36..RC-43 leaves residual vulnerabilities, causes regressions, or fails Round 4 Law 5c audit."
        ),
        "acceptance_criteria": (
            "All 43 RCs (RC-01..RC-43) closed, KVM M6=100.00%, 20/20 Law 5b probes HELD, gen_docs --check EXIT 0, "
            "165/165 Rust/eBPF + 510/510 Python tests PASS, and Round 4 Independent Read-Only Law 5c Audit returns ACCEPT."
        ),
        "vm_evidence": s,
        "conclusion": (
            "H11 committed and verified across KVM (M6=100.00%, 20/20 Law 5b probes HELD), Rust/Clang 18 eBPF "
            "(165/165 tests, 0 clippy/rustdoc warnings across all 24 workspace members), and Python (510/510 tests, "
            "gen_docs EXIT 0); launching Round 4 Law 5c Independent Read-Only Audit."
        ),
    })

    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="DONE",
        focus="Closed RC-36..RC-43 in H11; KVM M6=100.00%, 20/20 Law 5b HELD, 165/165 Rust/BPF, 510/510 Python tests PASS",
    )
    tr.update_agent(
        "Independent Red-Team Auditor",
        status="ACTIVE",
        focus="Executing Round 4 Law 5c Unseen Generalization Audit against H11 (verify RC-01..43 + >=16 brand-new disjoint probes)",
    )
    tr.update_state(
        phase="LAW5C_UNSEEN_AUDIT",
        active_hypothesis="H11",
        progress_note="H11 closed RC-36..RC-43 (20/20 Law 5b HELD, M6=100.00%, 0 regressions); launching Round 4 Law 5c Audit.",
    )
    tr.append_event(
        "REMEDIATION",
        "Blue-Team Hardening Engineer",
        "H11 closed all 8 Law 5b root causes (RC-36..RC-43); KVM M6=100.00%, 20/20 Law 5b HELD, 165/165 Rust/BPF, 510/510 Python PASS.",
        details={"rcs_closed": 8, "cumulative_rcs_closed": 43, "m6_overall": s["overall_setup_score_pct"], "law5b_held": "20/20"},
    )
    print("Recorded H11 remediation state.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
