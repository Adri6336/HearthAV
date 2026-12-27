#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 4 Independent Red-Team Audit (REVISE, 11 root causes) in Session 9 tracker.
Marks H5 and H6 REVISED per Law 2/4 and opens H7 for Blue-Team root-cause remediation."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_qs as tr  # noqa: E402

RT_REPORT = SCRIPT_DIR.parent / "redteam" / "rt_law4_report.json"


def main() -> int:
    rt = json.loads(RT_REPORT.read_text(encoding="utf-8"))
    rc_ids = [rc["id"] for rc in rt.get("root_causes", [])]
    crit = sum(1 for rc in rt.get("root_causes", []) if rc.get("severity") == "CRITICAL")
    high = sum(1 for rc in rt.get("root_causes", []) if rc.get("severity") == "HIGH")
    med = sum(1 for rc in rt.get("root_causes", []) if rc.get("severity") == "MEDIUM")
    low = sum(1 for rc in rt.get("root_causes", []) if rc.get("severity") == "LOW")

    tr.upsert_hypothesis({
        "id": "H5",
        "status": "REVISED",
        "conclusion": (
            f"REVISED after Law 4 Red-Team Audit (verdict=REVISE, 0/240 SHA-256 overlap): "
            f"Stream 1A+1B passed 100% of self-written M5 probes, but independent read-only Red-Team "
            f"broke 1A/1B with live KVM/C11/Rust PoCs (RC-01, RC-02, RC-03 [CRIT], RC-04 [CRIT], RC-05, RC-11). "
            f"Superseded by H7 root-cause hardening."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H6",
        "status": "REVISED",
        "conclusion": (
            f"REVISED after Law 4 Red-Team Audit (verdict=REVISE, 0/240 SHA-256 overlap): "
            f"Stream 1C+1D+1E passed 100% of self-written M5 probes and 10/10 unseen benign twins, "
            f"but independent Red-Team exposed live bypasses & packaging/UX gaps (RC-06, RC-07 [CRIT], "
            f"RC-08, RC-09, RC-10). Superseded by H7 root-cause hardening."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H7",
        "cycle": "S9-C5",
        "title": "Blue-Team Root-Cause Remediation of All 11 Law 4 Red-Team Findings (RC-01..RC-11)",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/quiet-shield-v1",
        "status": "ACTIVE",
        "problem": (
            f"Law 4 Red-Team Audit R1 (32 SHA-256-disjoint probes: 22 adversarial, 10 unseen benign twins) "
            f"returned REVISE with {len(rc_ids)} root causes ({crit} CRIT, {high} HIGH, {med} MED, {low} LOW): "
            f"{', '.join(rc_ids)}."
        ),
        "hypothesis": (
            "Closing all 11 root causes at the architectural root — STATE_SECRET_COMPONENT (0x103) LSM "
            "ancestry for path_link/file_truncate, hardened alerts-v3/apps/immune.sock peer & ledger HMAC + "
            "persisted nonces + upper TTL bound, safe fd-pinned ProtectHome healing, bidirectional 8-cue IPC + "
            "active watch_iocs + Role::Developer interpreter credential exfil sever, unified UID 1000..65533 "
            "across all 21 downstream files, multi-lineage/per-UID flood attribution without victim framing, "
            "complete self.bpf.c & protocol==0 wall handling, and Quiet Shield packaging/upgrade/sysctl(ptrace=1,io_uring=1) — "
            "will pass 32/32 Law 4 probes, 240/240 M6 corpus (100.00%, BTFR=0.00%), AND earn unconditional ACCEPT "
            "in an unseen Law 5 Generalization Red-Team audit."
        ),
        "null_hypothesis": (
            "Hardening RC-01..RC-11 introduces desktop workflow breakage (BTFR > 0%), fails Clang 18 BPF/Clippy/"
            "Rustdoc/gen_docs gates, or fails unseen Law 5 Red-Team generalization probes."
        ),
        "acceptance_criteria": (
            "32/32 Law 4 probes PASS; 240/240 M6 KVM == 100.00% (BTFR=0.00%); all Rust/Clang-18/C11 LSM/Python "
            "tests + gen_docs --check EXIT 0; Law 5 unseen SHA-256-disjoint Red-Team audit returns unconditional ACCEPT."
        ),
        "mechanism": "Parallel Blue-Team Stream B1 (Python + Confinement LSM + Systemd + Packaging) and Stream B2 (Rust Workspace + Core eBPF).",
        "vm_evidence": {
            "law4_r1_verdict": rt.get("verdict"),
            "law4_r1_probes_defended": rt.get("probes_defended"),
            "law4_r1_probes_broken": rt.get("probes_broken"),
            "law4_r1_benign_twins": f"{rt.get('benign_twins_passed')}/{rt.get('benign_twins_total')}",
            "law4_r1_sha256_overlap": rt.get("sha256_overlap_with_master"),
            "root_causes": rc_ids,
        },
        "conclusion": "ACTIVE: Dispatching parallel Blue-Team Streams B1 & B2 to remediate RC-01..RC-11.",
    })

    tr.update_agent(
        "Independent Red-Team Reviewer",
        status="DONE",
        focus=f"Law 4 R1 complete: REVISE ({rt.get('probes_broken')}/22 adv broken, 10/10 twins pass, {len(rc_ids)} RCs, 0 overlap)",
    )
    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="ACTIVE",
        focus="Remediating RC-01..RC-11 across parallel Streams B1 (Py/LSM/Pkg) & B2 (Rust/BPF)",
    )
    tr.update_state(
        current_phase=f"Phase 4 · Law 4 Audit Returned REVISE ({crit} CRIT, {high} HIGH) -> Blue-Team Hardening H7 (RC-01..RC-11)",
    )
    tr.append_event(
        "REDTEAM_LAW4_R1",
        "Independent Red-Team Reviewer",
        f"Law 4 R1 Verdict: REVISE on 6d87405 (14/32 defended, 18/22 adv broken, 10/10 unseen benign twins passed, 0/240 SHA-256 overlap, {len(rc_ids)} RCs: {crit}C/{high}H/{med}M/{low}L). H5/H6 REVISED; H7 opened.",
        details={"verdict": rt.get("verdict"), "root_causes": rc_ids},
    )
    tr.rebuild_notebook()
    print("Recorded Law 4 REVISE and opened H7.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
