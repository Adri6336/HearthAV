#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Round 8 Law 5g Red-Team REJECT (H15 -> REVISED) and open Cycle C11 (H16 -> TESTING)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

RT8_REPORT = tr.RESEARCH_ROOT / "redteam" / "rt_law5g_report.json"


def main() -> int:
    rt8 = json.loads(RT8_REPORT.read_text(encoding="utf-8"))
    summary = rt8["summary"]
    total = summary["total_probes"]
    held = summary["defenses_held"]
    broken = summary["defenses_broken"]

    hyps = json.loads((tr.STATE_DIR / "hypotheses.json").read_text(encoding="utf-8"))
    h15 = next(h for h in hyps if h["id"] == "H15")
    h15["status"] = "REVISED"
    h15["conclusion"] = (
        f"REVISED after Round 8 Law 5g Independent Read-Only Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, "
        "0 CRITICAL, 0 SHA-256 overlap vs 498 prior digests): closed RC-59 (648/648 truth table) and RC-58 vectors, "
        "verified all 8 cross-layer probes & 4 benign twins, while exposing 3 genuine deeper findings RC-60..RC-62 "
        "(0 CRITICAL, 1 HIGH, 2 MEDIUM). Superseded by H16."
    )
    tr.upsert_hypothesis(h15)

    tr.upsert_hypothesis({
        "id": "H16",
        "cycle": "S8-C11",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 3 Round 8 Law 5g Findings (RC-60..RC-62)",
        "problem": (
            f"Round 8 Law 5g Audit rejected H15 (5a0ddbd) with {broken}/{total} broken probes exposing 0 CRITICAL and "
            "3 remaining root causes RC-60..RC-62: RC-60 (HIGH cross-reboot maintenance lease replay because /run "
            "nonce store is volatile tmpfs and CLOCK_BOOTTIME resets without binding /proc/sys/kernel/random/boot_id), "
            "RC-61 (MEDIUM setup_desktop._remove_offline_companions Windows list2cmdline quoting crashing POSIX "
            "/bin/sh -c ESP cleanup + hardcoded sudo), and RC-62 (MEDIUM setup_bootloader cross-variable DEFAULT->$GRUB_CMDLINE_LINUX, "
            "embedded/quoted self-ref false ALREADY, and POSIX export GRUB_CMDLINE_LINUX= dropping SELinux)."
        ),
        "hypothesis": (
            "Remediating RC-60 (binding /proc/sys/kernel/random/boot_id UUID into the canonical HMAC-SHA256 payload "
            "across all 4 lease issuers/verifiers), RC-61 (replacing list2cmdline with shlex.quote and hardcoded sudo "
            "with _authorization(guide) in setup_desktop._remove_offline_companions while staying <= 2,000 LOC), and "
            "RC-62 (supporting export GRUB_CMDLINE_LINUX*= in _GRUB_KEY_RE, failing closed on cross-variable refs, "
            "and requiring standalone whitespace-delimited self-ref spans) closes all 62 cumulative RCs (RC-01..RC-62) "
            "with 0 regressions and Round 9 unconditional ACCEPT."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-60..RC-62 leaves residual bypasses, breaks tests, or fails Round 9 Law 5h audit."
        ),
        "acceptance_criteria": (
            "All 62 RCs (RC-01..RC-62) closed, KVM M6=100.00%, 20/20 Law 5g probes HELD, gen_docs --check EXIT 0, "
            "all Rust/eBPF & Python suites PASS, and Round 9 Independent Read-Only Law 5h Audit returns ACCEPT."
        ),
        "vm_evidence": {},
        "conclusion": "In progress: remediating RC-60..RC-62 on research/hearthsetup-v1.",
    })

    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus=f"Round 8 Law 5g Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN -> RC-60..RC-62, 0 CRIT; 0 prod edits)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating all 3 Round 8 Law 5g root causes (RC-60..RC-62) under H16",
    )
    tr.update_state(
        phase="BLUE_TEAM_REMEDIATION_H16",
        active_hypothesis="H16",
        progress_note=f"Round 8 Law 5g Audit REJECTED H15 ({broken}/{total} broken, 0 CRIT -> RC-60..RC-62); H16 remediation underway.",
    )
    tr.append_event(
        "REDTEAM_AUDIT",
        "Independent Red-Team Auditor",
        f"Round 8 Law 5g Audit on H15 (5a0ddbd): REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, 0 CRIT, 3 RCs: RC-60..RC-62).",
        details={"verdict": "REJECT", "total": total, "held": held, "broken": broken, "rcs": ["RC-60", "RC-61", "RC-62"]},
    )
    print("Recorded Round 8 REJECT and opened H16.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
