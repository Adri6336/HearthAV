#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Round 1 Law 4 Red-Team Audit (REJECT, RC-01..RC-16) and open H9 remediation."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

RT_REPORT = tr.RESEARCH_ROOT / "redteam" / "rt_law4_report.json"


def main() -> int:
    rt = json.loads(RT_REPORT.read_text(encoding="utf-8"))
    summary = rt.get("summary", {})
    held = int(summary.get("held", 5))
    broken = int(summary.get("broken", 35))
    total = int(summary.get("total_probes", 40))

    hyps = tr._read_json(tr.HYPOTHESES_FILE, [])
    h8 = next((h for h in hyps if h.get("id") == "H8"), None)
    if h8 is not None:
        h8["status"] = "REVISED"
        h8["commit_sha"] = "8a10beb"
        h8["revert_cmd"] = "git revert --no-edit 8a10beb"
        h8["peer_review"] = (
            f"Law 4 Independent Read-Only Red-Team Audit (Round 1, 40 SHA-256-disjoint KVM probes, "
            f"0 overlap vs 334 dev items, 0 production files edited): REJECT ({held}/{total} HELD, "
            f"{broken}/{total} BROKEN -> 16 distinct root causes RC-01..RC-16: 6 CRITICAL, 6 HIGH, 4 MEDIUM)."
        )
        tr.upsert_hypothesis(h8)

    tr.upsert_hypothesis({
        "id": "H9",
        "cycle": "S8-C4",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Root-Cause Remediation of All 16 Law 4 Red-Team Findings (RC-01..RC-16)",
        "problem": (
            "Independent Law 4 Red-Team Audit rejected H8 (8a10beb) with 35/40 broken probes exposing 16 root causes: "
            "Anchor::open uid==0 failing on /home/<user> (RC-01), dead protected_pids (RC-02), BASH_FUNC & 30 env-var "
            "bootstrap hijacks (RC-03), menu/empty-challenge/tier-1 disarm bypasses (RC-04), Arch/openSUSE setup_plan "
            "crash & unwired run0/doas (RC-05), .desktop single-quote injection & TOCTOU (RC-06), FIFO O_NONBLOCK hangs "
            "& manifest bypasses (RC-07), outer lock symlink truncation (RC-08), service.rs double-ingest & ledger DoS "
            "(RC-09), build-core cache parent/symlink bypass (RC-10), lease OverflowError/type confusion (RC-11), TUI "
            "--verbose/Zalgo/Fp/CR escape leaks (RC-12), BLS unwired & quoted lsm= corruption (RC-13), mouse/USB-C PD "
            "battery FPs & immutable distros (RC-14), SigwinchWakeup clobber & mono TERM (RC-15), and tier=-1/dir_fd "
            "receipt/start fsync gaps (RC-16)."
        ),
        "hypothesis": (
            "Root-cause remediation across self.bpf.c, anchors.rs, live.rs, service.rs, hearth-fusion, "
            "setup_selfprotect.py, build-core.py, setup_platform.py, setup_plan.py, setup_desktop.py, setup_core.py, "
            "setup_bootloader.py, installer_tui_term.py, installer_tui.py, and install-hearthav.sh will achieve "
            "40/40 HELD on Law 4 probes, 100.00% on KVM M6, 0 host/Rust/eBPF/doc regressions, and pass Law 5 unseen "
            "generalization audit."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-01..RC-16 leaves residual bypasses, breaks existing setup/TUI/Rust tests, or "
            "fails brand-new Law 5 unseen generalization probes."
        ),
        "acceptance_criteria": (
            "40/40 Law 4 KVM probes HELD, KVM M6=100.00%, gen_docs --check EXIT 0, all Python & offline Rust/Clang "
            "BPF/Clippy/rustdoc tests PASS, and Independent Law 5 Unseen Generalization Audit returns ACCEPT."
        ),
        "vm_evidence": {},
        "conclusion": "In progress: remediating RC-01..RC-16 across Rust/eBPF, Python, and shell.",
    })

    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus=f"Law 4 Audit COMPLETE: REJECT ({held}/{total} HELD, {broken}/{total} BROKEN -> RC-01..RC-16)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating RC-01..RC-16 (H9) across eBPF, Rust, Python, and install-hearthav.sh",
    )
    tr.update_state(
        phase="H9_BLUE_TEAM_REMEDIATION",
        active_hypothesis="H9",
        progress_note="Law 4 Red-Team returned REJECT (RC-01..RC-16); H8 marked REVISED; executing H9 root-cause fixes.",
    )
    tr.append_event(
        "REDTEAM_AUDIT",
        "Independent Red-Team Auditor",
        f"Round 1 Law 4 Audit REJECT on 8a10beb: {held}/{total} HELD, {broken}/{total} BROKEN (16 RCs: 6 CRIT, 6 HIGH, 4 MED).",
        details={"verdict": "REJECT", "held": held, "broken": broken, "rcs": 16},
    )
    print("Recorded Law 4 REJECT and opened H9.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
