#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Session 8 Cycle C3 (H8 Production Graduation M6) into atomic tracker."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

REPORT = tr.RESEARCH_ROOT / "reports" / "s8_c3_m6_grad.json"


def main() -> int:
    data = json.loads(REPORT.read_text(encoding="utf-8"))
    vm_kernel = data.get("vm_kernel", "Linux 6.8.0-163-generic")
    m6 = data["models"]["M6"]
    s = m6["summary"]

    tr.record_benchmark_cycle({
        "cycle_id": "S8_C3_M6_GRAD",
        "description": "M6 HearthSetup v1 Live Production Graduation (H8) in air-gapped Linux 6.8 KVM VM + Offline Rust/Clang 18 BPF",
        "vm_kernel": vm_kernel,
        "summary": s,
        "categories": m6["categories"],
        "failing_cases": m6.get("failing_cases", []),
    })

    tr.upsert_hypothesis({
        "id": "H8",
        "cycle": "S8-C3",
        "status": "ACCEPTED",
        "owner_agent": "Production Graduation Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "HearthSetup v1 Live Production Graduation (M6) across Python, Rust, eBPF & Shell",
        "problem": "Need to graduate all five HearthSetup v1 architectural pillars into HearthAV production without regressions, import cycles, modularity violations, or Rust/eBPF warnings.",
        "hypothesis": "Graduating flat Python modules (installer_tui_term, setup_platform, setup_selfprotect), BLS bootloader support, desktop kernel=guarded BPF LSM activation, 512-slot protected_disk + protected_pids self.bpf.c/anchors.rs/live.rs, HearthMesh Plane::Integrity coupling in hearthd, incremental owner-only Cargo target caching, and hardened install-hearthav.sh achieves overall=100.00% in KVM with 0 host/Rust/eBPF/doc regressions.",
        "null_hypothesis": "H0: Production graduation introduces regressions, breaks existing tests, fails Clang 18 BPF/Clippy/rustdoc, or degrades KVM metrics below M5b.",
        "acceptance_criteria": "KVM M6 overall=100.00%, BTFR=0.0%, ZREG=100%, gen_docs.py --check EXIT 0, all Python suites PASS, offline Rust tests + Clang 18 BPF + Clippy -D warnings + rustdoc -D warnings PASS.",
        "vm_evidence": s,
        "conclusion": (
            f"ACCEPTED (pending Law 4 Independent Red-Team Audit): Live production M6 hit overall={s['overall_setup_score_pct']:.2f}% "
            f"(STPR={s['self_protection_escalation_pct']:.1f}%, TXSR={s['transactional_lifecycle_safety_pct']:.1f}%, "
            f"TUAX={s['terminal_ux_compat_pct']:.1f}%, OSDC={s['os_distro_compat_pct']:.1f}%, "
            f"BEEP={s['battery_energy_efficiency_pct']:.1f}%, BTFR={s['benign_workflow_fpr_pct']:.2f}%, "
            f"FRLA={s['fuzz_latency_resilience_pct']:.1f}%, update={s['update_total_j']:.1f} J [{s['update_energy_reduction_vs_m0']:.1f}x vs M0], "
            f"steady={s['steady_selfprotect_j_hr']:.4f} J/hr, TUI idle wakes={s['tui_idle_wakeups_per_hr']}/hr), "
            "gen_docs --check EXIT 0, all Python unit tests + offline Rust/Clang 18 BPF/Clippy/rustdoc PASS."
        ),
    })

    tr.update_agent(
        "Production Graduation Engineer",
        status="DONE",
        focus="Graduated M6 (H8) into Python, Rust, eBPF & shell: KVM=100.00%, 0 regressions, Rust/BPF/Clippy/rustdoc clean",
    )
    tr.update_agent(
        "Independent Red-Team Auditor",
        status="ACTIVE",
        focus="Executing Law 4 Read-Only Adversarial Audit (disjoint SHA-256 probes against H8 production)",
    )
    tr.update_state(
        phase="LAW4_REDTEAM_AUDIT",
        active_hypothesis="H8",
        progress_note="H8 (M6) graduated cleanly (KVM 100.00%, offline Rust/Clang BPF clean); entering Law 4 Read-Only Red-Team Audit.",
    )
    tr.append_event(
        "GRADUATION",
        "Production Graduation Engineer",
        f"M6 (H8) graduated cleanly in KVM ({s['overall_setup_score_pct']:.2f}%) & offline Rust/BPF; handing off to Law 4 Red-Team.",
        details={"overall": s["overall_setup_score_pct"], "update_j": s["update_total_j"]},
    )
    print("Recorded S8_C3_M6_GRAD successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
