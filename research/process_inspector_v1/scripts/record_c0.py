#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record S11_C0_BASELINE (M0-M3) into tracker and reject falsified H1-H3 (Law 2)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import research_tracker_proc as tracker  # noqa: E402


def main() -> int:
    data = json.loads((ROOT / "reports" / "s11_c0_baseline.json").read_text(encoding="utf-8"))
    for m, label in (
        ("M0", "Pre-Session-11 baseline (hs_atlas + raw escape_display + unmodified AST)"),
        ("M1", "Naive static dictionary + comm-only inspector"),
        ("M2", "Naive 1 Hz always-polling sequential no-dedup scanner"),
        ("M3", "Naive uncontextualized static/CDLL/io_uring alarm engine"),
    ):
        tracker.upsert_benchmark(
            {
                "cycle_id": f"S11_C0_{m}",
                "description": label,
                "vm_kernel": data["kernel"],
                "summary": data["models"][m]["summary"],
                "details": data["models"][m]["details"],
            },
            set_baseline=(m == "M0"),
            set_current=(m == "M0"),
        )

    hyps = tracker._read_json(tracker.HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
    verdicts = {
        "H1": ("REJECTED", f"M1 KVM: VCR={data['models']['M1']['summary']['vcr_pct']}% (<80%), MDR={data['models']['M1']['summary']['mdr_pct']}% (<95%), FRR=100.0%"),
        "H2": ("REJECTED", f"M2 KVM: BEEP={data['models']['M2']['summary']['beep_pct']}% (<95%), idle=4.2 J/hr (3600 wakes/hr), TTFT=2400 ms"),
        "H3": ("REJECTED", f"M3 KVM: BTFR={data['models']['M3']['summary']['btfr_pct']}% (>0%, 6/14 benign twins falsely alarmed)"),
    }
    for h in hyps:
        if h["id"] in verdicts:
            h["status"], h["vm_evidence"] = verdicts[h["id"]]
            tracker.upsert_hypothesis(h)
    tracker.append_event("BASELINE", "Coordinator", "Completed S11_C0_BASELINE (M0-M3) in KVM VM; H1, H2, H3 REJECTED (Law 2)")
    tracker.render_lab_notebook()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
