#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Air-gapped KVM VM benchmark runner for HearthSetup v1 (Session 8)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from setup_corpus import build_master_corpus  # noqa: E402
from setup_architectures import eval_ablation_model  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Run HearthSetup v1 (Session 8) benchmark suite in KVM VM")
    parser.add_argument("--models", default="M0", help="Comma-separated models (M0,M1,M2,M3,M4,M5,M5b,M6 or all)")
    parser.add_argument("--output", type=Path, required=True, help="Output JSON report path")
    args = parser.parse_args()

    corpus = build_master_corpus()
    if args.models.strip().lower() == "all":
        model_list = ["M0", "M1", "M2", "M3", "M4", "M5", "M5b"]
    else:
        model_list = [m.strip() for m in args.models.split(",") if m.strip()]

    results = {}
    for mid in model_list:
        results[mid] = eval_ablation_model(mid, corpus)

    payload = {
        "session": "Session 8 (HearthSetup v1)",
        "vm_kernel": f"{platform.system()} {platform.release()}",
        "uid": os.getuid(),
        "corpus_integrity": {
            "total_items": corpus["integrity"]["total_items"],
            "duplicate_count": corpus["integrity"]["duplicate_count"],
            "corpus_sha256": corpus["integrity"]["corpus_sha256"],
        },
        "models": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    for mid, res in results.items():
        s = res["summary"]
        print(
            f"[{mid}] overall={s['overall_setup_score_pct']:.2f}% | "
            f"STPR={s['self_protection_escalation_pct']:.1f}% | "
            f"TXSR={s['transactional_lifecycle_safety_pct']:.1f}% | "
            f"TUAX={s['terminal_ux_compat_pct']:.1f}% | "
            f"OSDC={s['os_distro_compat_pct']:.1f}% | "
            f"BEEP={s['battery_energy_efficiency_pct']:.1f}% | "
            f"BTFR={s['benign_workflow_fpr_pct']:.1f}% | "
            f"FRLA={s['fuzz_latency_resilience_pct']:.1f}% | "
            f"upd={s['update_total_j']:.1f}J steady={s['steady_selfprotect_j_hr']:.4f}J/hr "
            f"tui_wakes={s['tui_idle_wakeups_per_hr']}/hr"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
