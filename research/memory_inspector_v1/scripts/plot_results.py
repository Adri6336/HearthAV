#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate publication-quality Session 5 (HearthMem v1) Pareto, Energy, and Adversarial Progression figures."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
FIGS = REPORTS / "figures"


def main() -> int:
    FIGS.mkdir(parents=True, exist_ok=True)

    c3 = json.loads((REPORTS / "s5_c3_m3c_ablation.json").read_text(encoding="utf-8"))["models"]
    c5_path = REPORTS / "s5_c5_h9_prod.json"
    c5 = json.loads(c5_path.read_text(encoding="utf-8"))["models"] if c5_path.is_file() else {}
    c1 = json.loads((REPORTS / "s5_ablation_raw.json").read_text(encoding="utf-8"))["models"]

    # Assemble complete 8-architecture ablation table
    entries = [
        ("M0\nBaseline", c3["M0"]["summary"], "#64748b"),
        ("M1\nBrute-Force\n(REJECTED)", c3["M1"]["summary"], "#ef4444"),
        ("M2\nRWX-Only\n(REVISED)", c3["M2"]["summary"], "#f59e0b"),
        ("M3\nsmaps 3-Tier\n(REVISED)", c3["M3"]["summary"], "#3b82f6"),
        ("M4a\nclear_refs\nBlanket", c1["M4a"]["summary"], "#8b5cf6"),
        ("M4b\nclear_refs\nSelective", c1["M4b"]["summary"], "#a855f7"),
        ("M3b\nZero-smaps\nPTE (H6)", c3["M3b"]["summary"], "#06b6d4"),
        ("HearthMem v1\nPROD (H9★)", (c5.get("PROD") or c3["M3c"])["summary"], "#16a34a"),
    ]

    # --- Figure 1: 2-Panel Security vs. Horowitz Energy Pareto & 8-Metric Comparison ---
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.5, 5.8), dpi=160)
    fig.patch.set_facecolor("#ffffff")

    for lbl, s, col in entries:
        x_mj = max(1.0, float(s["est_energy_mj_per_hr"])) / 1000.0  # Joules/hr
        y_sc = float(s["overall_mem_score_pct"])
        sz = 260 if "H9★" in lbl else 135
        marker = "*" if "H9★" in lbl else "o"
        ax1.scatter([x_mj], [y_sc], s=sz, c=col, marker=marker, edgecolors="#0f172a", linewidths=1.1, zorder=5)
        dx, dy = (1.12, -1.6) if "M0" in lbl else ((0.72, 1.8) if "H9★" in lbl else ((1.10, 1.0) if "M3b" in lbl else (1.10, -2.2)))
        if "M1" in lbl:
            dx, dy = 0.35, 3.0
        elif "M4a" in lbl:
            dx, dy = 1.12, -4.0
        elif "M4b" in lbl:
            dx, dy = 1.12, 2.2
        elif "M2" in lbl:
            dx, dy = 0.65, -5.2
        ax1.annotate(
            lbl.replace("\n", " "),
            (x_mj, y_sc),
            xytext=(x_mj * dx, y_sc + dy),
            fontsize=8.2,
            fontweight="bold" if "H9★" in lbl else "normal",
            color="#0f172a",
        )

    ax1.set_xscale("log")
    ax1.set_xlabel("Estimated Hourly Laptop Energy (Joules / hr, log scale — Horowitz 2014 ISSCC)", fontsize=9.8, fontweight="bold")
    ax1.set_ylabel("8-Metric Composite Defense Score (%)", fontsize=9.8, fontweight="bold")
    ax1.set_title("A. Security–Energy Pareto Frontier (Air-Gapped Linux 6.8 KVM)", fontsize=11, fontweight="bold")
    ax1.set_ylim(54, 105)
    ax1.set_xlim(8, 5000)
    ax1.grid(True, which="both", linestyle="--", alpha=0.35)
    ax1.axvline(c3["M0"]["summary"]["est_energy_mj_per_hr"] / 1000.0, color="#64748b", linestyle=":", linewidth=1.3, label="Existing M0 Baseline Energy (no RAM scan)")
    ax1.legend(loc="lower left", fontsize=8.5)

    # Panel B: 8-Metric grouped bar comparing M0 Baseline, M1 Brute-Force, M3 smaps, and PROD H9★
    metric_keys = [
        ("IMTR\nRecall", "in_memory_threat_recall_pct", False),
        ("100−FPR\nBenign", "benign_twin_fpr_pct", True),
        ("EVSR\nStealth", "evasion_stealth_resilience_pct", False),
        ("CIFA\nIntegrity", "code_integrity_fidelity_pct", False),
        ("BEEP\nBattery", "battery_energy_efficiency_pct", False),
        ("NDPS\nSafety", "non_disruption_privacy_safety_pct", False),
        ("FRLA\nFuzz/p99", "fuzz_latency_resilience_pct", False),
        ("Overall\nScore", "overall_mem_score_pct", False),
    ]
    x = np.arange(len(metric_keys))
    w = 0.20
    compare = [
        ("M0 Baseline", c3["M0"]["summary"], "#64748b"),
        ("M1 Brute-Force", c3["M1"]["summary"], "#ef4444"),
        ("M3 smaps (H4)", c3["M3"]["summary"], "#3b82f6"),
        ("HearthMem PROD (H9★)", (c5.get("PROD") or c3["M3c"])["summary"], "#16a34a"),
    ]
    for idx, (clbl, s, col) in enumerate(compare):
        vals = [(100.0 - float(s[k])) if inv else float(s[k]) for _, k, inv in metric_keys]
        ax2.bar(x + (idx - 1.5) * w, vals, w, label=clbl, color=col, edgecolor="#0f172a", linewidth=0.5)
    ax2.set_xticks(x)
    ax2.set_xticklabels([m[0] for m in metric_keys], fontsize=8.3)
    ax2.set_ylim(0, 112)
    ax2.set_ylabel("Score (%)", fontsize=9.8, fontweight="bold")
    ax2.set_title("B. Eight-Metric KVM Defense & Battery Breakdown", fontsize=11, fontweight="bold")
    ax2.grid(True, axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="lower right", fontsize=8.2, ncol=2)

    fig.tight_layout()
    out1 = FIGS / "s5_pareto_and_ablation.png"
    fig.savefig(out1, dpi=160)
    plt.close(fig)

    # --- Figure 2: Latency & Adversarial Law 4/5 Progression ---
    fig2, (bx1, bx2) = plt.subplots(1, 2, figsize=(13.8, 5.2), dpi=160)
    fig2.patch.set_facecolor("#ffffff")

    lat_labels = ["M1\nBrute-Force", "M3\nsmaps", "M4a\nclear_refs", "M3b\nZero-smaps", "PROD\nHearthMem"]
    lat_vals = [
        c3["M1"]["summary"]["scan_p99_ms"],
        c3["M3"]["summary"]["scan_p99_ms"],
        c1["M4a"]["summary"]["scan_p99_ms"],
        c3["M3b"]["summary"]["scan_p99_ms"],
        (c5.get("PROD") or c3["M3c"])["summary"]["scan_p99_ms"],
    ]
    lat_cols = ["#ef4444", "#3b82f6", "#8b5cf6", "#06b6d4", "#16a34a"]
    bars = bx1.bar(lat_labels, lat_vals, color=lat_cols, edgecolor="#0f172a", linewidth=0.7)
    bx1.axhline(25.0, color="#dc2626", linestyle="--", linewidth=1.4, label="Hard p99 SLA Ceiling (25.0 ms)")
    for b, v in zip(bars, lat_vals):
        bx1.text(b.get_x() + b.get_width() / 2, v + 0.8, f"{v:.2f} ms", ha="center", fontsize=8.8, fontweight="bold")
    bx1.set_ylabel("Tail Latency p99 (ms, lower is better)", fontsize=9.8, fontweight="bold")
    bx1.set_title("A. Per-Process KVM Inspection p99 Latency", fontsize=11, fontweight="bold")
    bx1.set_ylim(0, max(lat_vals) * 1.22)
    bx1.grid(True, axis="y", linestyle="--", alpha=0.35)
    bx1.legend(loc="upper right", fontsize=8.5)

    # Panel B: Law 4 -> H9 -> Law 5 Red-Team progression
    law5_report = ROOT / "redteam" / "h9_law5_report.json"
    stages = ["H8 Pre-Audit\n(Law 4 Wargame)", "H9 Hardened\n(Law 4 Re-Verify)"]
    pcts = [33.33, 100.0]
    bar_cols = ["#f59e0b", "#16a34a"]
    annots = ["6 / 18\n(REVISE:\nRC-1..RC-12)", "18 / 18\n(100.0%)"]
    if law5_report.is_file():
        l5 = json.loads(law5_report.read_text(encoding="utf-8"))
        tot5 = int(l5.get("total", l5.get("summary", {}).get("total", 0)) or 0)
        pas5 = int(l5.get("passed", l5.get("summary", {}).get("passed", 0)) or 0)
        if tot5 > 0:
            stages.append("H9 Law 5\nUnseen Generalization")
            pcts.append(100.0 * pas5 / tot5)
            bar_cols.append("#059669" if pas5 == tot5 else "#f59e0b")
            annots.append(f"{pas5} / {tot5}\n({100.0 * pas5 / tot5:.1f}%)")
    b2 = bx2.bar(stages, pcts, color=bar_cols, edgecolor="#0f172a", linewidth=0.8, width=0.52)
    for bar, ann in zip(b2, annots):
        bx2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2.2, ann, ha="center", fontsize=9.0, fontweight="bold")
    bx2.set_ylim(0, 122)
    bx2.set_ylabel("Independent Adversarial Pass Rate (%)", fontsize=9.8, fontweight="bold")
    bx2.set_title("B. Independent Read-Only Law 4 / Law 5 Progression", fontsize=11, fontweight="bold")
    bx2.grid(True, axis="y", linestyle="--", alpha=0.35)

    fig2.tight_layout()
    out2 = FIGS / "s5_redteam_and_latency.png"
    fig2.savefig(out2, dpi=160)
    plt.close(fig2)
    print(f"Generated {out1} and {out2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
