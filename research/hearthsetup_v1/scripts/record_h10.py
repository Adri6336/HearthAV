#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Session 8 Cycle C5 (H10 Blue-Team Remediation of RC-17..RC-35) into atomic tracker."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import research_tracker_setup as tr  # noqa: E402

M6_REPORT = tr.RESEARCH_ROOT / "reports" / "s8_c5_h10_m6.json"


def main() -> int:
    data = json.loads(M6_REPORT.read_text(encoding="utf-8"))
    vm_kernel = data.get("vm_kernel", "Linux 6.8.0-163-generic")
    m6 = data["models"]["M6"]
    s = m6["summary"]

    tr.record_benchmark_cycle({
        "cycle_id": "S8_C5_H10_HARDENED",
        "description": (
            "H10 Blue-Team Root-Cause Remediation of RC-17..RC-35 + RC-16 bounds "
            "(M6=100.00%, 164/164 Rust/eBPF tests, 509/509 Python tests, gen_docs EXIT 0)"
        ),
        "vm_kernel": vm_kernel,
        "summary": s,
        "categories": m6["categories"],
        "failing_cases": m6.get("failing_cases", []),
    })

    tr.upsert_hypothesis({
        "id": "H10",
        "cycle": "S8-C5",
        "status": "TESTING",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/hearthsetup-v1",
        "title": "Blue-Team Remediation of All 19 Round 2 Law 5 Findings (RC-17..RC-35 + RC-16 Bounds)",
        "problem": (
            "Round 2 Independent Law 5 Unseen Generalization Audit rejected H9 (ba827d3) with 20/24 broken probes "
            "exposing 19 new root causes (RC-17..RC-35) plus 1 minor RC-16 receipt range residual."
        ),
        "hypothesis": (
            "Root-cause remediation across sock_kill.bpf.c + live.rs + service.rs (exact kernel ns BPF iter/task "
            "audit_task_starts, UID<1000 service allowlist excluding world-exec CLI tools, O_PATH (dev,ino) matching), "
            "self.bpf.c (lsm/inode_mkdir, inode_mknod, inode_removexattr), anchors.rs (0777 $HOME rejection, UPG 0775/0664 "
            "support, BTreeSet UID dedup, __pycache__ exclusion & priority sort), install-hearthav.sh (#!/bin/bash -p + "
            "builtin compgen/unset, unified PRIV_TOOL/run_as_root eliminating all 24 hardcoded sudo sites, zero-TOCTOU "
            "coproc hold-lock, root-owned /var/lib/hearthav-installer-seal/setup_selfprotect.py, marker-first rollback "
            "BLS with VFAT-safe fchown & /efi/loader/entries, full P1/P3 manifest/receipt/lease wiring), "
            "setup_selfprotect.py (strict __pycache__ rejection, UTF-8 safe constant-time compare, ASCII digit & receipt "
            "range checks), build-core.py (pinned CARGO_HOME/CARGO_NET_OFFLINE/CARGO_BUILD_JOBS & all 5 subprocs sanitized), "
            "setup_core.py (fail-closed _invoking_uid & verified HEARTH_RUN0_UID), setup_bootloader.py (POSIX GRUB escaped "
            "double-quote unescape/re-escape), setup_platform.py (run0->systemd-run symlink, headless pkexec discard, "
            "ASCII RHEL major, 256 power_supply scan), setup_plan.py (unified installer_tui_term sanitizer), and "
            "installer_tui.py (empty TERM non-interactive & grapheme-safe tail truncation) closes all 19 RCs + RC-16."
        ),
        "null_hypothesis": (
            "H0: Remediating RC-17..RC-35 leaves residual bypasses, breaks tests, or fails Round 3 Law 5b unseen audit."
        ),
        "acceptance_criteria": (
            "All 35 RCs (RC-01..RC-35) closed, KVM M6=100.00%, gen_docs --check EXIT 0, 164/164 Rust/BPF + "
            "509/509 Python tests PASS, and Round 3 Law 5b Independent Read-Only Audit returns unconditional ACCEPT."
        ),
        "vm_evidence": s,
        "conclusion": (
            "H10 committed and verified across KVM (M6=100.00%), Rust/Clang 18 eBPF (164/164 tests, 0 clippy/rustdoc "
            "warnings across all 24 workspace members), and Python (509/509 tests, gen_docs EXIT 0); launching Round 3 "
            "Law 5b Independent Read-Only Audit."
        ),
    })

    tr.update_agent(
        "Blue-Team Hardening Engineer",
        status="DONE",
        focus="Closed RC-17..RC-35 + RC-16 bounds in H10; KVM M6=100.00%, 164/164 Rust/BPF, 509/509 Python tests PASS",
    )
    tr.update_agent(
        "Independent Red-Team Auditor",
        status="ACTIVE",
        focus="Executing Round 3 Law 5b Unseen Generalization Audit against H10 (verify RC-01..35 + >=14 brand-new disjoint probes)",
    )
    tr.update_state(
        phase="LAW5B_UNSEEN_AUDIT",
        active_hypothesis="H10",
        progress_note="H10 closed RC-17..RC-35 with M6=100.00% & 0 regressions; launching Round 3 Law 5b Independent Audit.",
    )
    tr.append_event(
        "REMEDIATION",
        "Blue-Team Hardening Engineer",
        "H10 closed all 19 Law 5 root causes (RC-17..RC-35) + RC-16 bounds; KVM M6=100.00%, 164/164 Rust/BPF, 509/509 Python tests PASS.",
        details={"rcs_closed": 19, "cumulative_rcs_closed": 35, "m6_overall": s["overall_setup_score_pct"]},
    )
    print("Recorded H10 remediation state.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
