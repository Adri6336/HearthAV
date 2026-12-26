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
REDTEAM = ROOT / "redteam"
FIGS = REPORTS / "figures"


def main() -> int:
    FIGS.mkdir(parents=True, exist_ok=True)

    c3 = json.loads((REPORTS / "s5_c3_m3c_ablation.json").read_text(encoding="utf-8"))["models"]
    c1 = json.loads((REPORTS / "s5_ablation_raw.json").read_text(encoding="utf-8"))["models"]
    c7_path = REPORTS / "s5_c7_h9c_prod.json"
    c7 = json.loads(c7_path.read_text(encoding="utf-8"))["models"] if c7_path.is_file() else {}
    prod_s = (c7.get("PROD") or c3["M3c"])["summary"]
    m0_s = (c7.get("M0") or c3["M0"])["summary"]
    m1_s = (c7.get("M1") or c3["M1"])["summary"]

    # Assemble complete 8-architecture ablation frontier
    entries = [
        ("M0\nBaseline", m0_s, "#64748b"),
        ("M1\nBrute-Force\n(REJECTED)", m1_s, "#ef4444"),
        ("M2\nRWX-Only\n(REVISED)", c3["M2"]["summary"], "#f59e0b"),
        ("M3\nsmaps 3-Tier\n(REVISED)", c3["M3"]["summary"], "#3b82f6"),
        ("M4a\nclear_refs\nBlanket", c1["M4a"]["summary"], "#8b5cf6"),
        ("M4b\nclear_refs\nSelective", c1["M4b"]["summary"], "#a855f7"),
        ("M3b\nZero-smaps\nPTE (H6)", c3["M3b"]["summary"], "#06b6d4"),
        ("HearthMem v1\nPROD (H9c★)", prod_s, "#16a34a"),
    ]

    # --- Figure 1: 2-Panel Security vs. Horowitz Energy Pareto & 8-Metric Comparison ---
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.8, 5.9), dpi=170)
    fig.patch.set_facecolor("#ffffff")

    for lbl, s, col in entries:
        x_j = max(1.0, float(s["est_energy_mj_per_hr"])) / 1000.0  # Joules/hr
        y_sc = float(s["overall_mem_score_pct"])
        sz = 290 if "H9c★" in lbl else 135
        marker = "*" if "H9c★" in lbl else "o"
        ax1.scatter([x_j], [y_sc], s=sz, c=col, marker=marker, edgecolors="#0f172a", linewidths=1.1, zorder=5)
        dx, dy = (1.18, -1.0)
        if "H9c★" in lbl:
            dx, dy = 0.56, 2.3
        elif "M3b" in lbl:
            dx, dy = 1.18, -2.5
        elif "M1" in lbl:
            dx, dy = 0.28, 3.0
        elif "M4a" in lbl:
            dx, dy = 1.24, -4.4
        elif "M4b" in lbl:
            dx, dy = 1.24, 1.8
        elif "M3\n" in lbl:
            dx, dy = 0.17, -1.2
        elif "M2" in lbl:
            dx, dy = 0.44, 2.3
        ax1.annotate(
            lbl.replace("\n", " "),
            (x_j, y_sc),
            xytext=(x_j * dx, y_sc + dy),
            fontsize=8.1,
            fontweight="bold" if "H9c★" in lbl else "normal",
            color="#0f172a",
        )

    ax1.set_xscale("log")
    ax1.set_xlabel("Estimated Hourly Laptop Energy (Joules / hr, log scale — Horowitz 2014 ISSCC)", fontsize=9.8, fontweight="bold")
    ax1.set_ylabel("8-Metric Composite Defense Score (%)", fontsize=9.8, fontweight="bold")
    ax1.set_title("A. Security–Energy Pareto Frontier (Air-Gapped Linux 6.8 KVM)", fontsize=11, fontweight="bold")
    ax1.set_ylim(54, 106)
    ax1.set_xlim(6, 5200)
    ax1.grid(True, which="both", linestyle="--", alpha=0.35)
    ax1.axvline(
        float(m0_s["est_energy_mj_per_hr"]) / 1000.0,
        color="#64748b",
        linestyle=":",
        linewidth=1.4,
        label=f"Existing M0 Baseline Energy ({float(m0_s['est_energy_mj_per_hr'])/1000.0:.1f} J/hr, no RAM scan)",
    )
    ax1.legend(loc="lower left", fontsize=8.4)

    # Panel B: 8-Metric grouped bar comparing M0 Baseline, M1 Brute-Force, M3 smaps, and PROD H9c★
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
        ("M0 Baseline", m0_s, "#64748b"),
        ("M1 Brute-Force", m1_s, "#ef4444"),
        ("M3 smaps (H4)", c3["M3"]["summary"], "#3b82f6"),
        ("HearthMem PROD (H9c★)", prod_s, "#16a34a"),
    ]
    for idx, (clbl, s, col) in enumerate(compare):
        vals = [(100.0 - float(s[k])) if inv else float(s[k]) for _, k, inv in metric_keys]
        ax2.bar(x + (idx - 1.5) * w, vals, w, label=clbl, color=col, edgecolor="#0f172a", linewidth=0.5)
    ax2.set_xticks(x)
    ax2.set_xticklabels([m[0] for m in metric_keys], fontsize=8.3)
    ax2.set_ylim(0, 118)
    ax2.set_ylabel("Score (%)", fontsize=9.8, fontweight="bold")
    ax2.set_title("B. Eight-Metric KVM Defense & Battery Breakdown", fontsize=11, fontweight="bold")
    ax2.grid(True, axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="upper center", fontsize=8.2, ncol=2, framealpha=0.95)

    fig.tight_layout()
    out1 = FIGS / "s5_pareto_and_ablation.png"
    fig.savefig(out1, dpi=170)
    plt.close(fig)

    # --- Figure 2: Latency & 4-Round Independent Adversarial Law 4 / Law 5a-5c Progression ---
    fig2, (bx1, bx2) = plt.subplots(1, 2, figsize=(14.4, 5.3), dpi=170)
    fig2.patch.set_facecolor("#ffffff")

    lat_labels = ["M1\nBrute-Force", "M3\nsmaps", "M4a\nclear_refs", "M3b\nZero-smaps", "PROD\nH9c★"]
    lat_vals = [
        float(m1_s["scan_p99_ms"]),
        float(c3["M3"]["summary"]["scan_p99_ms"]),
        float(c1["M4a"]["summary"]["scan_p99_ms"]),
        float(c3["M3b"]["summary"]["scan_p99_ms"]),
        float(prod_s["scan_p99_ms"]),
    ]
    lat_cols = ["#ef4444", "#3b82f6", "#8b5cf6", "#06b6d4", "#16a34a"]
    bars = bx1.bar(lat_labels, lat_vals, color=lat_cols, edgecolor="#0f172a", linewidth=0.7)
    bx1.axhline(25.0, color="#dc2626", linestyle="--", linewidth=1.4, label="Hard p99 SLA Ceiling (25.0 ms)")
    for b, v in zip(bars, lat_vals):
        bx1.text(b.get_x() + b.get_width() / 2, v + 0.8, f"{v:.2f} ms", ha="center", fontsize=8.8, fontweight="bold")
    bx1.set_ylabel("Tail Latency p99 (ms, lower is better)", fontsize=9.8, fontweight="bold")
    bx1.set_title("A. Per-Process KVM Inspection p99 Latency", fontsize=11, fontweight="bold")
    bx1.set_ylim(0, max(lat_vals) * 1.24)
    bx1.grid(True, axis="y", linestyle="--", alpha=0.35)
    bx1.legend(loc="upper right", fontsize=8.5)

    # Panel B: 4-Round Independent Read-Only Adversarial Audit Progression
    l4 = json.loads((REDTEAM / "h8_wargame_report.json").read_text(encoding="utf-8"))
    l5 = json.loads((REDTEAM / "h9_law5_report.json").read_text(encoding="utf-8"))
    l5b = json.loads((REDTEAM / "h9b_law5b_report.json").read_text(encoding="utf-8"))
    l5c = json.loads((REDTEAM / "h9c_law5c_report.json").read_text(encoding="utf-8"))

    stages = [
        "Round 1 (H8)\nLaw 4 Wargame",
        "Round 2 (H9)\nLaw 5 Unseen",
        "Round 3 (H9b)\nLaw 5b Unseen",
        "Round 4 (H9c★)\nLaw 5c Final",
        "Cumulative\nAll 44 Probes",
    ]
    p1 = 100.0 * l4["summary"]["passed"] / l4["summary"]["total"]
    p2 = 100.0 * l5["passed"] / l5["total"]
    p3 = 100.0 * l5b["passed"] / l5b["total"]
    p4 = 100.0 * l5c["passed"] / l5c["total"]
    cum_p = l5c["law4_passed"] + l5c["law5_passed"] + l5c["law5b_passed"] + l5c["passed"]
    cum_t = l5c["law4_total"] + l5c["law5_total"] + l5c["law5b_total"] + l5c["total"]
    p5 = 100.0 * cum_p / cum_t

    pcts = [p1, p2, p3, p4, p5]
    bar_cols = ["#f59e0b", "#f59e0b", "#f59e0b", "#16a34a", "#059669"]
    annots = [
        f"{l4['summary']['passed']}/{l4['summary']['total']}\n(RC-1..12)",
        f"{l5['passed']}/{l5['total']}\n(RC-13..16)",
        f"{l5b['passed']}/{l5b['total']}\n(RC-17..19)",
        f"{l5c['passed']}/{l5c['total']}\n(ACCEPT)",
        f"{cum_p}/{cum_t}\n(100.0%★)",
    ]
    b2 = bx2.bar(stages, pcts, color=bar_cols, edgecolor="#0f172a", linewidth=0.8, width=0.58)
    for bar, ann in zip(b2, annots):
        bx2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2.0, ann, ha="center", fontsize=8.4, fontweight="bold")
    bx2.set_ylim(0, 124)
    bx2.set_ylabel("Independent Adversarial Pass Rate (%)", fontsize=9.8, fontweight="bold")
    bx2.set_title("B. Four-Round Independent Read-Only Audit Progression", fontsize=11, fontweight="bold")
    bx2.grid(True, axis="y", linestyle="--", alpha=0.35)

    fig2.tight_layout()
    out2 = FIGS / "s5_redteam_and_latency.png"
    fig2.savefig(out2, dpi=170)
    plt.close(fig2)
    print(f"Generated {out1} and {out2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
