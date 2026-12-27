#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finalize Session 11 tracker with M6*, H9-H10 verdicts, and COMPLETE status."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import research_tracker_proc as tracker  # noqa: E402


def main() -> int:
    m6 = json.loads((ROOT / "reports" / "s11_c4_m6.json").read_text(encoding="utf-8"))
    tracker.upsert_benchmark(
        {
            "cycle_id": "S11_C4_M6_FINAL",
            "description": "Hardened HearthProc v1 M6* (RC-01..RC-21 closed, 140/140 Red-Team UNCONDITIONAL ACCEPT)",
            "vm_kernel": m6["kernel"],
            "summary": m6["models"]["M6"]["summary"],
            "details": m6["models"]["M6"]["details"],
        },
        set_baseline=False,
        set_current=True,
    )
    hyps = tracker._read_json(tracker.HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
    for h in hyps:
        if h["id"] == "H9":
            h["status"] = "REVISED"
            h["vm_evidence"] = "Round 1 (85 probes, 0 overlap) exposed 16 real RCs (RC-01..RC-16, 39/85 pass -> REVISE); all fixed at root cause (85/85 pass)."
            tracker.upsert_hypothesis(h)
        elif h["id"] == "H10":
            h["status"] = "ACCEPTED"
            h["vm_evidence"] = "Round 2 exposed 5 residual RCs (RC-17..RC-21, 31/39 -> REVISE); fixed at root cause; Round 3 Law 5b UNCONDITIONAL ACCEPT (85/85 + 39/39 + 16/16 = 140/140 probes, 14/14 benign twins, 0 overlap, 21/21 RCs closed)."
            tracker.upsert_hypothesis(h)
    state = tracker._read_json(tracker.STATE_FILE, {})
    state["status"] = "COMPLETE"
    state["current_phase"] = "COMPLETE · M6* Unconditional Law 5b ACCEPT (140/140 probes, 21/21 RCs closed)"
    state["updated_at"] = tracker.utc_now()
    state["git"] = tracker.collect_git_snapshot()
    tracker._atomic_write_json(tracker.STATE_FILE, state)
    tracker.append_event("COMPLETE", "Coordinator", "Session 11 HearthProc v1 complete: M6*=99.40%, 140/140 Red-Team UNCONDITIONAL ACCEPT")
    tracker.render_lab_notebook()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
