#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Round 2 Law 5 Audit (REJECT, RC-17..RC-35) and open H10 remediation."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

RT5_REPORT = tr.RESEARCH_ROOT / "redteam" / "rt_law5_report.json"


def main() -> int:
    rt = json.loads(RT5_REPORT.read_text(encoding="utf-8"))
    summary = rt.get("summary", {})
    held = int(summary.get("held", 4))
    broken = int(summary.get("broken", 20))
    total = int(summary.get("total_probes", 24))

    hyps = tr._read_json(tr.HYPOTHESES_FILE, [])
    h9 = next((h for h in hyps if h.get("id") == "H9"), None)
    if h9 is not None:
        h9["status"] = "REVISED"
        h9["commit_sha"] = "ba827d3"
        h9["revert_cmd"] = "git revert --no-edit ba827d3"
        h9["peer_review"] = (
            f"Law 5 Independent Read-Only Unseen Generalization Audit (Round 2, {total} brand-new SHA-256-disjoint "
            f"KVM probes, 0 overlap vs 374 prior digests, 0 production files edited): REJECT ({held}/{total} HELD, "
            f"{broken}/{total} BROKEN -> 19 new root causes RC-17..RC-35: 5 CRITICAL, 5 HIGH, 8 MEDIUM, 2 LOW)."
        )
        tr.upsert_hypothesis(h9)

    tr.upsert_hypothesis({
        "id": "H10",
        "cycle": "S8-C5",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Root-Cause Remediation of All 19 Law 5 Findings (RC-17..RC-35 + RC-16 Residual)",
        "problem": (
            "Round 2 Law 5 Unseen Generalization Audit rejected H9 (ba827d3) with 20/24 broken probes exposing "
            "19 root causes RC-17..RC-35: 10ms /proc/stat jiffy vs exact kernel ns start_boottime mismatch (RC-17), "
            "unprivileged 32-slot sibling exhaustion & mntns TOCTOU (RC-18), missing lsm/inode_mkdir/mknod/removexattr "
            "(RC-19), anchors 0777 home/UPG 0775/dup UIDs (RC-20), compgen/unset function hijack & BASH_ENV before line 1 "
            "(RC-21), 24 hardcoded /usr/bin/sudo bypassing PRIV_TOOL (RC-22), open-lock drop-reopen TOCTOU (RC-23), "
            "$APP_DIR/setup_selfprotect.py bricking installed_files() & pre-reboot tamper (RC-24), __pycache__ .pyc "
            "manifest bypass (RC-25), Unicode digit/surrogate/non-ASCII hmac crashes (RC-26), build-core CARGO_HOME/"
            "subproc env leaks (RC-27), setup_core _invoking_uid run0/Unicode bugs (RC-28), GRUB escaped quote lsm= "
            "duplication (RC-29), BLS rollback/VFAT fchown/dir fsync//efi (RC-30), run0 symlink/headless pkexec/Unicode "
            "RHEL (RC-31), >32 power_supply slice (RC-32), setup_plan._safe_log_line divergence (RC-33), empty TERM "
            "_interactive & tail-truncate grapheme split (RC-34), unwired P1/P3 lifecycle APIs (RC-35), and receipt "
            "negative uid/tier bounds (RC-16 residual)."
        ),
        "hypothesis": (
            "Root-cause remediation across self.bpf.c, sock_kill.bpf.c, anchors.rs, live.rs, service.rs, "
            "setup_selfprotect.py, build-core.py, setup_platform.py, setup_plan.py, setup_core.py, "
            "setup_bootloader.py, installer_tui.py, and install-hearthav.sh will achieve 24/24 HELD on Law 5 probes, "
            "100.00% on KVM M6, 0 host/Rust/eBPF/doc regressions, and pass Round 3 Law 5b Unseen Generalization Audit."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-17..RC-35 leaves residual bypasses, breaks existing tests, or fails Round 3 Law 5b "
            "unseen generalization audit."
        ),
        "acceptance_criteria": (
            "All 19 Law 5 RCs (RC-17..RC-35) + RC-16 residual closed, KVM M6=100.00%, gen_docs --check EXIT 0, "
            "all Rust/Clang BPF/Clippy/rustdoc & Python tests PASS, and Round 3 Law 5b Audit returns UNCONDITIONAL ACCEPT."
        ),
        "vm_evidence": {},
        "conclusion": "In progress: remediating RC-17..RC-35 across eBPF, Rust, Python, and shell.",
    })

    tr.update_agent(
        "Independent Red-Team Auditor",
        status="DONE",
        focus=f"Round 2 Law 5 Audit COMPLETE: REJECT ({held}/{total} HELD, {broken}/{total} BROKEN -> RC-17..RC-35)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating RC-17..RC-35 (H10) across eBPF, Rust, Python, and install-hearthav.sh",
    )
    tr.update_state(
        phase="H10_BLUE_TEAM_REMEDIATION",
        active_hypothesis="H10",
        progress_note="Law 5 Red-Team returned REJECT (RC-17..RC-35); H9 marked REVISED; executing H10 root-cause fixes.",
    )
    tr.append_event(
        "REDTEAM_AUDIT",
        "Independent Red-Team Auditor",
        f"Round 2 Law 5 Audit REJECT on ba827d3: {held}/{total} HELD, {broken}/{total} BROKEN (19 new RCs: 5 CRIT, 5 HIGH, 8 MED, 2 LOW).",
        details={"verdict": "REJECT", "held": held, "broken": broken, "rcs": 19},
    )
    print("Recorded Law 5 REJECT and opened H10.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
