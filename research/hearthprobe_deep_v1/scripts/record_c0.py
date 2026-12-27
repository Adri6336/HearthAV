#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record official KVM VM S13_C0_BASELINE (M0, M1, M2) and H1-H4 REJECTED verdicts."""

from __future__ import annotations

import json
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
REPORTS_DIR = SCRIPT_DIR.parent / "reports"
sys.path.insert(0, str(SCRIPT_DIR))
import research_tracker_deep as tracker  # noqa: E402


def main() -> int:
    m0 = json.loads((REPORTS_DIR / "s13_c0_m0.json").read_text(encoding="utf-8"))
    m1 = json.loads((REPORTS_DIR / "s13_c0_m1.json").read_text(encoding="utf-8"))
    m2 = json.loads((REPORTS_DIR / "s13_c0_m2.json").read_text(encoding="utf-8"))

    tracker.upsert_benchmark(
        {
            "cycle_id": "S13_C0_M0",
            "description": "Unmodified HearthProbe Fast baseline (air-gapped KVM VM)",
            "vm_kernel": "6.8.0-163-generic",
            "summary": m0["summary"],
            "categories": m0.get("categories", {}),
        },
        set_baseline=True,
        set_current=True,
    )
    tracker.upsert_benchmark(
        {
            "cycle_id": "S13_C0_M1",
            "description": "Eager unthrottled DeepProbe baseline (air-gapped KVM VM)",
            "vm_kernel": "6.8.0-163-generic",
            "summary": m1["summary"],
            "categories": m1.get("categories", {}),
        },
        set_baseline=False,
        set_current=False,
    )
    tracker.upsert_benchmark(
        {
            "cycle_id": "S13_C0_M2",
            "description": "Unverified IoC >= 3.0 + 0th-order entropy + raw strings baseline (KVM VM)",
            "vm_kernel": "6.8.0-163-generic",
            "summary": m2["summary"],
            "categories": m2.get("categories", {}),
        },
        set_baseline=False,
        set_current=False,
    )

    hyps_data = tracker._read_json(tracker.HYPOTHESES_FILE, {"hypotheses": []})
    updates = {
        "H1": (
            "REJECTED",
            f"KVM M0: DER={m0['summary']['der_pct']}% (12/48), LOC_ERR={m0['summary']['loc_err_kib']} KiB, OVERALL={m0['summary']['overall_hpd_score_pct']}%",
            "Falsified: unmodified HearthProbe Fast misses bloated (>32 MiB), low-entropy Mantovani, repeating-key XOR, AI/ML Pickle/GGUF/Safetensors, and LOTL vectors.",
        ),
        "H2": (
            "REJECTED",
            f"KVM M0: FRR={m0['summary']['frr_pct']}%, DISS_AUC={m0['summary']['diss_auc']}, NAT_ACC={m0['summary']['nat_acc_pct']}%",
            "Falsified: capped/opaque files collapse silently to T0/0.0 and scalar scoring cannot separate verified OS binaries from /tmp implants.",
        ),
        "H3": (
            "REJECTED",
            f"KVM M1: VOI_BEEP={m1['summary']['voi_beep_pct']}%, OVERALL={m1['summary']['overall_hpd_score_pct']}%",
            "Falsified: eager unthrottled DeepProbe drastically exceeds battery and wake-rate limits.",
        ),
        "H4": (
            "REJECTED",
            f"KVM M2: XOR_BTFR={m2['summary']['xor_btfr_pct']}% (6/44 benign compressed twins FP), RQ_UIINJ={m2['summary']['rq_uiinj_pct']}%, FRR={m2['summary']['frr_pct']}%",
            "Falsified: unverified Friedman IoC + 0th-order entropy triggers 13.64% benign-twin FPR and raw technical strings fail readability/completeness.",
        ),
    }
    for h in hyps_data.get("hypotheses", []):
        if h.get("id") in updates:
            status, ev, conc = updates[h["id"]]
            h["status"] = status
            h["vm_evidence"] = ev
            h["conclusion"] = conc
    tracker._atomic_write_json(tracker.HYPOTHESES_FILE, hyps_data)
    tracker.append_event("BASELINE", "Coordinator", "Recorded S13_C0_BASELINE (M0=46.33%, M1=48.00%, M2=50.70%); H1-H4 REJECTED")
    tracker.render_lab_notebook()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
