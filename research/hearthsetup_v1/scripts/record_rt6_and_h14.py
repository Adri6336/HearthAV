#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Round 6 Law 5e Red-Team REJECT (H13 -> REVISED) and open Cycle C9 (H14 -> TESTING)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

RT6_REPORT = tr.RESEARCH_ROOT / "redteam" / "rt_law5e_report.json"


def main() -> int:
    rt6 = json.loads(RT6_REPORT.read_text(encoding="utf-8"))
    summary = rt6["summary"]
    total = summary["total_probes"]
    held = summary["defenses_held"]
    broken = summary["defenses_broken"]

    hyps = json.loads((tr.STATE_DIR / "hypotheses.json").read_text(encoding="utf-8"))
    h13 = next(h for h in hyps if h["id"] == "H13")
    h13["status"] = "REVISED"
    h13["conclusion"] = (
        f"REVISED after Round 6 Law 5e Independent Read-Only Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, "
        "0 CRITICAL, 0 SHA-256 overlap vs 458 prior digests): closed RC-51 & RC-53 completely and verified all 4 "
        "cross-layer probes & 4 benign twins, while exposing 3 surgical root causes RC-55..RC-57 (0 CRITICAL, 1 HIGH, "
        "2 MEDIUM). Superseded by H14."
    )
    tr.upsert_hypothesis(h13)

    tr.upsert_hypothesis({
        "id": "H14",
        "cycle": "S8-C9",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 3 Round 6 Law 5e Findings (RC-55..RC-57)",
        "problem": (
            f"Round 6 Law 5e Audit rejected H13 (87d0bc1) with {broken}/{total} broken probes exposing 0 CRITICAL and "
            "3 remaining root causes RC-55..RC-57: RC-55 (HIGH _is_monotonic_protection_upgrade checked old_kernel!='bpf' "
            "instead of real 'guarded'/'lsm' and omitted start_now and not transactional allowing zero-lease --no-start "
            "daemon kill), RC-56 (MEDIUM headless --gui fallback skipped CORE_UPDATE_LEASE and standalone --terminal "
            "updates/downgrades lacked lease minting), and RC-57 (MEDIUM GRUB POSIX ${GRUB_CMDLINE_LINUX:-} dropped "
            "SELinux and prepended lsm= before $GRUB_CMDLINE_LINUX broke effective last-lsm ordering)."
        ),
        "hypothesis": (
            "Remediating RC-55..RC-57 structurally across setup_core.py (strict O_NOFOLLOW kernel_cfg check allowing "
            "only real pre-BPF 'cgroup'/'firewall' modes + requiring start_now and not transactional for monotonic_ok), "
            "install-hearthav.sh + setup_plan.py + setup_desktop.py (issuing CORE_UPDATE_LEASE inside the terminal else "
            "branch for headless --gui fallback and minting standalone terminal update/uninstall leases via "
            "setup_plan.maybe_mint_standalone_lease while keeping setup_desktop.py <= 2,000 LOC), and setup_bootloader.py "
            "(POSIX ${var:-...}/${var-...}/${var:+...}/${var:=...} matching + true positional /bin/sh token expansion "
            "order) closes all 57 cumulative RCs (RC-01..RC-57) with 0 regressions and Round 7 unconditional ACCEPT."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-55..RC-57 leaves residual bypasses, breaks lifecycle flows, or fails Round 7 audit."
        ),
        "acceptance_criteria": (
            "All 57 RCs (RC-01..RC-57) closed, KVM M6=100.00%, 20/20 Law 5e probes HELD, gen_docs --check EXIT 0, "
            "all Rust/eBPF & Python suites PASS, and Round 7 Independent Read-Only Law 5f Audit returns ACCEPT."
        ),
        "vm_evidence": {},
        "conclusion": "In progress: remediating RC-55..RC-57 on research/hearthsetup-v1.",
    })

    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus=f"Round 6 Law 5e Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN -> RC-55..RC-57, 0 CRIT; 0 prod edits)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating all 3 Round 6 Law 5e root causes (RC-55..RC-57) under H14",
    )
    tr.update_state(
        phase="BLUE_TEAM_REMEDIATION_H14",
        active_hypothesis="H14",
        progress_note=f"Round 6 Law 5e Audit REJECTED H13 ({broken}/{total} broken, 0 CRIT -> RC-55..RC-57); H14 remediation underway.",
    )
    tr.append_event(
        "REDTEAM_AUDIT",
        "Independent Red-Team Auditor",
        f"Round 6 Law 5e Audit on H13 (87d0bc1): REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, 0 CRIT, 3 RCs: RC-55..RC-57).",
        details={"verdict": "REJECT", "total": total, "held": held, "broken": broken, "rcs": ["RC-55", "RC-56", "RC-57"]},
    )
    print("Recorded Round 6 REJECT and opened H14.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
