#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Round 5 Law 5d Red-Team REJECT (H12 -> REVISED) and open Cycle C8 (H13 -> TESTING)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

RT5_REPORT = tr.RESEARCH_ROOT / "redteam" / "rt_law5d_report.json"


def main() -> int:
    rt5 = json.loads(RT5_REPORT.read_text(encoding="utf-8"))
    summary = rt5["summary"]
    total = summary["total_probes"]
    held = summary["defenses_held"]
    broken = summary["defenses_broken"]

    hyps = json.loads((tr.STATE_DIR / "hypotheses.json").read_text(encoding="utf-8"))
    h12 = next(h for h in hyps if h["id"] == "H12")
    h12["status"] = "REVISED"
    h12["conclusion"] = (
        f"REVISED after Round 5 Law 5d Independent Read-Only Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, "
        "0 CRITICAL, 0 SHA-256 overlap vs 438 prior digests): closed RC-46, RC-47, RC-48, RC-50 and all CRITICAL "
        "Cargo ancestor-config RCE vectors, while exposing 4 second-order root causes RC-51..RC-54 (0 CRITICAL, "
        "3 HIGH, 1 MEDIUM). Superseded by H13."
    )
    tr.upsert_hypothesis(h12)

    tr.upsert_hypothesis({
        "id": "H13",
        "cycle": "S8-C8",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 4 Round 5 Law 5d Findings (RC-51..RC-54)",
        "problem": (
            f"Round 5 Law 5d Audit rejected H12 (a8a9498) with {broken}/{total} broken probes exposing 0 CRITICAL and "
            "4 remaining root causes RC-51..RC-54: RC-51 (HIGH root os.chmod/os.chown symlink TOCTOU in $WORK_DIR + root "
            "$HEARTH_DIR import), RC-52 (HIGH maintenance lease enforcement breaking post-reboot BPF LSM activation, "
            "update-disable-core, standalone uninstall & GUI update), RC-53 (HIGH build-core --fetch-only fresh ~/.cargo "
            "& uncreated rustup build.*/cargo crash), and RC-54 (MEDIUM multiline /etc/kernel/cmdline & self-referencing "
            "GRUB_CMDLINE_LINUX='$GRUB_CMDLINE_LINUX ...' SELinux drop)."
        ),
        "hypothesis": (
            "Remediating RC-51..RC-54 structurally across install-hearthav.sh (pure-stdlib stdout lease issuer/verifier "
            "eliminating root writes in $WORK_DIR and root $HEARTH_DIR imports; mkdir 0700 bootstrap rustup/cargo; "
            "GUI vs terminal lease lifecycle), setup_core.py + setup_plan.py + setup_desktop.py (RECEIPT fix, update "
            "lease accepted on remove, monotonic BPF/wall/gate upgrade & verified /proc/<ppid>/exe pkexec auth, "
            "standalone terminal mint_maintenance_lease), build-core.py (safe private 0700 CARGO_HOME creation during "
            "online --fetch-only), and setup_bootloader.py (multiline/#-comment cmdline handling & effective "
            "self-referencing GRUB assignment chains) closes all 54 cumulative RCs (RC-01..RC-54) with 0 regressions "
            "and Round 6 unconditional ACCEPT."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-51..RC-54 leaves residual vulnerabilities, breaks lifecycle paths, or fails Round 6 audit."
        ),
        "acceptance_criteria": (
            "All 54 RCs (RC-01..RC-54) closed, KVM M6=100.00%, 20/20 Law 5d probes HELD, gen_docs --check EXIT 0, "
            "all Rust/eBPF & Python suites PASS, and Round 6 Independent Read-Only Law 5e Audit returns ACCEPT."
        ),
        "vm_evidence": {},
        "conclusion": "In progress: remediating RC-51..RC-54 on research/hearthsetup-v1.",
    })

    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus=f"Round 5 Law 5d Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN -> RC-51..RC-54, 0 CRIT; 0 prod edits)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating all 4 Round 5 Law 5d root causes (RC-51..RC-54) under H13",
    )
    tr.update_state(
        phase="BLUE_TEAM_REMEDIATION_H13",
        active_hypothesis="H13",
        progress_note=f"Round 5 Law 5d Audit REJECTED H12 ({broken}/{total} broken, 0 CRIT -> RC-51..RC-54); H13 remediation underway.",
    )
    tr.append_event(
        "REDTEAM_AUDIT",
        "Independent Red-Team Auditor",
        f"Round 5 Law 5d Audit on H12 (a8a9498): REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, 0 CRIT, 4 RCs: RC-51..RC-54).",
        details={"verdict": "REJECT", "total": total, "held": held, "broken": broken, "rcs": [f"RC-{i}" for i in range(51, 55)]},
    )
    print("Recorded Round 5 REJECT and opened H13.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
