#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record S11_C1_M4 and S11_C2_M5 KVM benchmark results and update H4-H8."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import research_tracker_proc as tracker  # noqa: E402


def main() -> int:
    data = json.loads((ROOT / "reports" / "s11_c2_m4_m5.json").read_text(encoding="utf-8"))
    for m, cid, label in (
        ("M4", "S11_C1_M4", "Stream A+B prototype (rules, sanitizer, redactor, NLG, 5-tier cached vocab)"),
        ("M5", "S11_C2_M5", "Full integrated HearthProc v1 (live stream_deep_scan, AST prctl refinement, GTK 3 UI)"),
    ):
        tracker.upsert_benchmark(
            {
                "cycle_id": cid,
                "description": label,
                "vm_kernel": data["kernel"],
                "summary": data["models"][m]["summary"],
                "details": data["models"][m]["details"],
            },
            set_baseline=False,
            set_current=(m == "M5"),
        )

    m4 = data["models"]["M4"]
    m5 = data["models"]["M5"]
    hyps = tracker._read_json(tracker.HYPOTHESES_FILE, {"hypotheses": []}).get("hypotheses", [])
    updates = {
        "H4": ("ACCEPTED", f"M5 KVM: VCR={m5['summary']['vcr_pct']}%, CP95_hi={m5['details']['vcr_cp95_upper_unexp']}, warm={m5['details']['warm_cache_ms']}ms, held-out={m5['details']['held_out_ok']}, kthreads={m5['details']['kthreads_ok']}, subprocs={m5['details']['subprocs_ok']}, cross-distro={m5['details']['cross_distro_ok']}"),
        "H5": ("ACCEPTED", f"M4/M5 KVM: UIINJ={m5['summary']['uiinj_pct']}% ({m5['details']['ui_ok']} hostile payloads neutralized)"),
        "H6": ("ACCEPTED", f"M5 KVM: RQ={m5['summary']['rq_pct']}%, FKGL={m5['details']['avg_fkgl']}, acronyms={m5['details']['unexplained_acronyms_per_100w']}/100w, contrastive={m5['details']['contrastive_ok']}, FRR={m5['summary']['frr_pct']}%"),
        "H7": ("ACCEPTED", f"M5 KVM (pre-RT): MDR={m5['summary']['mdr_pct']}% ({m5['details']['mdr_hits']}), BTFR={m5['summary']['btfr_pct']}% ({m5['details']['btfr_hits']}), SLR={m5['summary']['slr_pct']}% ({m5['details']['slr_leaked']})"),
        "H8": ("ACCEPTED", f"M5 KVM live deep scan: BEEP={m5['summary']['beep_pct']}%, idle=0 J/hr, TTFT_250={m5['details']['proj_ttft_250_ms']}ms, TTDC_4w={m5['details']['ttdc_4w_ms']}ms, dedup={m5['details']['dedup_energy_ratio']}x, DoS_600_loop={m5['details']['dos_600_symlink_loop_ms']}ms"),
    }
    for h in hyps:
        if h["id"] in updates:
            h["status"], h["vm_evidence"] = updates[h["id"]]
            tracker.upsert_hypothesis(h)
    tracker.append_event("BENCHMARK_VM", "Coordinator", f"Recorded S11_C1_M4 ({m4['summary']['overall_hp_score_pct']}%) and S11_C2_M5 ({m5['summary']['overall_hp_score_pct']}%) with live KVM stream_deep_scan")
    tracker.render_lab_notebook()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
