#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record S10_C0_BASELINE (M0) and S10_C1 naive falsifications (M1, M2, M3) into live Session 10 state."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import research_tracker_ss as tr  # noqa: E402


def _load(name: str) -> dict:
    return json.loads((ROOT / "reports" / name).read_text(encoding="utf-8"))


def main() -> int:
    m0 = _load("s10_c0_m0_baseline.json")
    m1 = _load("s10_c1_m1_hardlock.json")
    m2 = _load("s10_c1_m2_polling.json")
    m3 = _load("s10_c1_m3_softtrust.json")
    r0 = _load("rust_proofs_m0.json")

    for cid, desc, rep in [
        ("S10_C0_BASELINE", "Honest unmodified post-Phase-1 baseline M0 (main @ 28d1dbe) in air-gapped Linux 6.8 KVM + Rust 1.95 lab", m0),
        ("S10_C1_M1_HARDLOCK", "Controlled ablation M1: naive blanket hard-lock (mandatory TPM2+FIDO2, blanket R/W lock, solo turn-taking sever)", m1),
        ("S10_C1_M2_POLLING", "Controlled ablation M2: naive 5 Hz USB/HID + 1 Hz TPM polling + unthrottled per-packet deep TLS reassembly", m2),
        ("S10_C1_M3_SOFTTRUST", "Controlled ablation M3: naive unanchored software trust (plaintext unseal, on-disk V_pkg, MCP stdio token, Role::Unknown-only C2)", m3),
    ]:
        tr.record_benchmark_cycle({
            "cycle_id": cid,
            "description": desc,
            "vm_kernel": "Linux 6.8.0-163-generic (KVM)",
            "summary": rep["summary"],
            "categories": rep["categories"],
        })

    # Keep M0 as current KPI snapshot until M4 lands (so naive M1-M3 don't masquerade as latest live code!)
    tr.update_state(kpis={"baseline": m0["summary"], "current": m0["summary"]})

    tr.upsert_hypothesis({
        "id": "H1",
        "status": "ACCEPTED",
        "commit_sha": "26c9dad",
        "vm_evidence": {
            "m0_summary": m0["summary"],
            "rust_tests_passed": r0.get("passed_tests"),
            "corpus_items": m0["total_items"],
            "corpus_sha256": m0["corpus_sha256"],
        },
        "conclusion": (
            "ACCEPTED: Honest KVM + Rust baseline M0 measured Overall=22.19% (STTR=5.36%, SZPR=1.92%, "
            "PTAG=6.82%, ACTD=0.00%, SILO=25.00%, BEEP=64.00%, BTFR=0.00%, 486 Rust tests green, 0/10 Phase 2 proofs), "
            "proving severe Phase 2 silicon, surgical-zone, physical-touch, and encrypted agentic-C2 gaps."
        ),
    })
    tr.upsert_hypothesis({
        "id": "H2",
        "status": "REJECTED",
        "commit_sha": "26c9dad",
        "vm_evidence": {"m1_summary": m1["summary"]},
        "conclusion": (
            "REJECTED (Law 2 falsification): Naive blanket hard-lock M1 reached only Overall=35.65% while breaking "
            "18/40 ordinary desktop workflows (BTFR=45.00% >> 0.00% gate) and collapsing non-dongle compatibility "
            "(SILO=20.83%), proving silent degradation & surgical boundaries are mandatory."
        ),
    })
    tr.upsert_hypothesis({
        "id": "H3",
        "status": "REJECTED",
        "commit_sha": "26c9dad",
        "vm_evidence": {"m2_summary": m2["summary"]},
        "conclusion": (
            "REJECTED (Law 2 falsification): Naive polling & per-packet deep TLS reassembly M2 blew battery ceilings "
            "(27,600 idle wakes/hr, 16.84 J/hr steady energy, BEEP=3.00% << 95.0% gate), proving strictly event-driven "
            "0 Hz idle silicon & L2-resident seq-delta turn-taking are required."
        ),
    })
    tr.upsert_hypothesis({
        "id": "H4",
        "status": "REJECTED",
        "commit_sha": "26c9dad",
        "vm_evidence": {"m3_summary": m3["summary"]},
        "conclusion": (
            "REJECTED (Law 2 falsification): Naive unanchored software shortcuts M3 preserved BTFR=0.00% but collapsed "
            "on STTR=26.79%, PTAG=20.45%, ACTD=27.78% (Overall=39.60%) against TPM bus-snooping, V_pkg .md5sums forgery, "
            "indirect MCP prompt injection, and Python/Node interpreter ReAct C2."
        ),
    })
    tr.upsert_hypothesis({"id": "H5", "status": "TESTING"})
    tr.upsert_hypothesis({"id": "H6", "status": "TESTING"})

    tr.update_agent("Corpus & Baseline Scientist", status="MERGED", focus="Merged 272-item corpus & KVM/Rust M0–M3 baselines (6266f58)")
    tr.update_state(current_phase="Phase 2 · M0–M3 Recorded (H1 ACCEPTED; H2–H4 REJECTED); Streams 2A, 2B, 2C+2D Implementing M4/M5")
    tr.append_event("BENCHMARK_VM", "Coordinator", "Recorded S10_C0_BASELINE (M0=22.19%) & S10_C1 ablations (M1 BTFR=45% REJECTED, M2 27.6k wakes/hr REJECTED, M3 soft-trust REJECTED).")
    tr.rebuild_notebook()
    print("Recorded S10_C0 and S10_C1 cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
