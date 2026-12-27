#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Round 4 Law 5c Red-Team REJECT (H11 -> REVISED) and open Cycle C7 (H12 -> TESTING)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

RT4_REPORT = tr.RESEARCH_ROOT / "redteam" / "rt_law5c_report.json"


def main() -> int:
    rt4 = json.loads(RT4_REPORT.read_text(encoding="utf-8"))
    summary = rt4["summary"]
    total = summary["total_probes"]
    held = summary["defenses_held"]
    broken = summary["defenses_broken"]

    hyps = json.loads((tr.STATE_DIR / "hypotheses.json").read_text(encoding="utf-8"))
    h11 = next(h for h in hyps if h["id"] == "H11")
    h11["status"] = "REVISED"
    h11["conclusion"] = (
        f"REVISED after Round 4 Law 5c Independent Read-Only Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, "
        "0 SHA-256 overlap vs 418 prior digests): confirmed RC-42, Step 2/4 seal deferral, Linux 6.8 BTF hooks, and "
        "double-fork run0 spoof closure, while exposing 7 second-order root causes RC-44..RC-50 (1 CRITICAL, 5 HIGH, "
        "1 MEDIUM). Superseded by H12."
    )
    tr.upsert_hypothesis(h11)

    tr.upsert_hypothesis({
        "id": "H12",
        "cycle": "S8-C7",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 7 Round 4 Law 5c Findings (RC-44..RC-50)",
        "problem": (
            f"Round 4 Law 5c Audit rejected H11 (4f9da0e) with {broken}/{total} broken probes exposing "
            "RC-44 (CRITICAL ancestor .cargo/config{.toml} RCE + unsanitized cargo fetch + non-bin bootstrap PATH), "
            "RC-45 (HIGH maintenance lease mac vs hmac_sha256 mismatch + unwired fail-open + lexicographic nonce eviction & race), "
            "RC-46 (HIGH _path_within_allowed_prefixes pref.resolve() symlink bypass & [] fail-open), "
            "RC-47 (HIGH anchors.rs is_private_upg_gid 4-way bypass + hardlinked .pyc Tier 4 bypass & subdir __pycache__), "
            "RC-48 (HIGH pre-reexec BASH_FUNC_umask%% + _HEARTH_REEXEC_P bypass + TZ='' shift + symlink APP_DIR fail-open), "
            "RC-49 (HIGH GRUB \\$var -> \\\\$var corruption + unclosed quote trap + quoted lsm=\"...\" override), and "
            "RC-50 (MEDIUM systemd 256 / Linux 6.8 run0 run-r<32-hex>.service rejection & SYSTEMD_EXEC_PID='0')."
        ),
        "hypothesis": (
            "Remediating all 7 root causes (RC-44..RC-50) structurally across build-core.py, anchors.rs, "
            "setup_selfprotect.py, setup_core.py, setup_desktop.py, setup_bootloader.py, and install-hearthav.sh "
            "closes all 50 cumulative RCs (RC-01..RC-50) with M6=100.00%, 20/20 Law 5c HELD, 0 regressions, and "
            "Round 5 unconditional ACCEPT."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-44..RC-50 leaves residual bypasses, breaks tests, or fails Round 5 Law 5d audit."
        ),
        "acceptance_criteria": (
            "All 50 RCs (RC-01..RC-50) closed, KVM M6=100.00%, 20/20 Law 5c probes HELD, gen_docs --check EXIT 0, "
            "all Rust/eBPF & Python suites PASS, and Round 5 Independent Read-Only Law 5d Audit returns ACCEPT."
        ),
        "vm_evidence": {},
        "conclusion": "In progress: remediating RC-44..RC-50 on research/hearthsetup-v1.",
    })

    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus=f"Round 4 Law 5c Audit REJECT ({held}/{total} HELD, {broken}/{total} BROKEN -> RC-44..RC-50; 0 prod edits)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating all 7 Round 4 Law 5c root causes (RC-44..RC-50) under H12",
    )
    tr.update_state(
        phase="BLUE_TEAM_REMEDIATION_H12",
        active_hypothesis="H12",
        progress_note=f"Round 4 Law 5c Audit REJECTED H11 ({broken}/{total} broken -> RC-44..RC-50); H12 remediation underway.",
    )
    tr.append_event(
        "REDTEAM_AUDIT",
        "Independent Red-Team Auditor",
        f"Round 4 Law 5c Audit on H11 (4f9da0e): REJECT ({held}/{total} HELD, {broken}/{total} BROKEN, 7 RCs: RC-44..RC-50).",
        details={"verdict": "REJECT", "total": total, "held": held, "broken": broken, "rcs": [f"RC-{i}" for i in range(44, 51)]},
    )
    print("Recorded Round 4 REJECT and opened H12.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
