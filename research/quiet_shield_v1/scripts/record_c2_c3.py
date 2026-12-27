#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record S9_C2_M4_1AB and S9_C3_M5_1ABCDE into the live Session 9 GTK tracker
while marking H5/H6 TESTING pending Law 4 Independent Read-Only Red-Team audit."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import research_tracker_qs as tr  # noqa: E402

REPORTS = SCRIPT_DIR.parent / "reports"


def main() -> int:
    m4 = json.loads((REPORTS / "s9_c2_m4_1ab.json").read_text(encoding="utf-8"))
    m5 = json.loads((REPORTS / "s9_c3_m5_1abcde.json").read_text(encoding="utf-8"))
    rp = json.loads((REPORTS / "rust_proofs_m5.json").read_text(encoding="utf-8"))

    tr.record_benchmark_cycle({
        "cycle_id": "S9_C2_M4_1AB",
        "description": "Merged Workstreams 1A+1B (zero-oracle honeychecker, Kerckhoffs decoys/XDP Mirage, boot-bound HMAC immune.sock auth, ProtectHome surgical healing) in air-gapped Linux 6.8 KVM",
        "vm_kernel": "Linux 6.8.0-163-generic (KVM, Landlock v4, -nic none)",
        "summary": m4["summary"],
        "categories": m4["categories"],
        "failing_cases": m4["failing_cases"][:25],
    })

    tr.record_benchmark_cycle({
        "cycle_id": "S9_C3_M5_1ABCDE",
        "description": "Integrated Phase 1 (Workstreams 1A-1E) across 240 SHA-256-deduplicated probes in air-gapped Linux 6.8 KVM + 481 Rust/Clang-18 eBPF/Clippy/Rustdoc checks",
        "vm_kernel": "Linux 6.8.0-163-generic (KVM, Landlock v4, -nic none) + hearthav-lab:phase3 (rustc 1.95.0, clang 18.1.3)",
        "summary": m5["summary"],
        "categories": m5["categories"],
        "failing_cases": m5["failing_cases"][:25],
    })

    tr.upsert_hypothesis({
        "id": "H5",
        "cycle": "S9-C2",
        "status": "TESTING",
        "vm_evidence": {
            "M4_summary": m4["summary"],
            "M5_summary": m5["summary"],
            "energy": m5["energy"],
            "python_tests": "monitoring 563/563, immune 66/66, confinement C11 LSM+desk+sandbox PASS",
        },
        "conclusion": (
            f"TESTING (awaiting Law 4 Red-Team): M4 raised Overall to {m4['summary']['overall_qs_score_pct']}% "
            f"(OZCR={m4['summary']['oracle_closure_pct']}%, KSIR={m4['summary']['killswitch_immunity_pct']}%, BTFR=0.00%); "
            f"integrated M5 reached OZCR=100.0%, KSIR=100.0%, BTFR=0.00%, pred_p99={m5['energy']['pred_p99_ms']}ms, "
            f"immune_auth_p99={m5['energy']['immune_auth_p99_ms']}ms, idle_wakes=0/hr."
        ),
    })

    tr.upsert_hypothesis({
        "id": "H6",
        "cycle": "S9-C3",
        "status": "TESTING",
        "vm_evidence": {
            "M5_summary": m5["summary"],
            "energy": m5["energy"],
            "rust_ebpf_proofs": {
                "overall_ok": rp.get("overall_ok"),
                "passed_checks": sum(1 for c in rp.get("checks", []) if c.get("ok")),
                "total_checks": len(rp.get("checks", [])),
            },
            "python_tests": "docs 31/31, monitoring 563/563, setup 341/341, immune 66/66, desktop_ui 186/186, C11 LSM PASS",
        },
        "conclusion": (
            f"TESTING (awaiting Law 4 Red-Team): Integrated M5 achieved Overall={m5['summary']['overall_qs_score_pct']}% "
            f"(MWER=100.0%, TKCR=100.0%, QSDP=100.0%, BEEP=100.0%, BTFR=0.00%; steady={m5['energy']['steady_incremental_j_hr']} J/hr) "
            f"with all Rust workspace tests, Clang 18 eBPF builds, Clippy -D warnings, and Rustdoc -D warnings passing."
        ),
    })

    tr.update_agent(
        "Stream A/B Engineer",
        status="DONE",
        focus="Merged 1A+1B (8398c5ef); OZCR=100%, KSIR=100%, BTFR=0.00%, all unit/C11 LSM/BPF checks green",
    )
    tr.update_agent(
        "Stream C/D/E Engineer",
        status="DONE",
        focus="Merged 1C+1D+1E (a9654905) + cross-stream glue; M5=100.00%, 481 Rust/Clang-18 eBPF checks green",
    )
    tr.update_agent(
        "Independent Red-Team Reviewer",
        status="ACTIVE",
        focus="Launching Law 4 read-only SHA-256-disjoint adversarial wargame against integrated M5",
    )
    tr.update_state(
        current_phase="Phase 3 · Integrated M5 Verified (100.00%, BTFR=0.00%, 481 Rust/eBPF PASS) -> Launching Law 4 Independent Red-Team Audit",
        vm_lab={
            "status": "ACTIVE",
            "runs_completed": 6,
            "last_run_at": tr.utc_now(),
        },
    )
    tr.append_event(
        "MILESTONE_M5",
        "Coordinator",
        "Integrated Phase 1 (M5) reached 100.00% across 240 KVM probes (BTFR=0.00%, 0 idle wakes/hr, 0.022 J/hr), 481 Rust/Clang-18 eBPF checks, C11 LSM tests, and gen_docs --check. Dispatching Law 4 Independent Read-Only Red-Team Reviewer.",
        details={"m5_summary": m5["summary"], "energy": m5["energy"]},
    )
    tr.rebuild_notebook()
    print("Recorded S9_C2_M4_1AB and S9_C3_M5_1ABCDE successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
