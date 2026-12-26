#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate publication-grade figures from Session 4 HearthImmune ML ablation reports."""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib-hearthav")
import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESEARCH_ROOT = Path(__file__).resolve().parents[1]
REPORTS_DIR = RESEARCH_ROOT / "reports"
FIG_DIR = REPORTS_DIR / "figures"


def main() -> int:
    ablation_path = REPORTS_DIR / "s4_ablation_matrix.json"
    if not ablation_path.is_file():
        print(f"Missing {ablation_path}", flush=True)
        return 1
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    data = json.loads(ablation_path.read_text(encoding="utf-8"))
    tbl = data["summary_table"]

    models = list(tbl.keys())
    short = [
        m.replace("M0_PROD_ADAPTIVE_AE", "M0: Prod AE")
         .replace("M1_ONLINEHD", "M1: OnlineHD")
         .replace("M2_DENSE_LTC_ODE6", "M2: LTC-ODE6")
         .replace("M3_DISCRETE_MINGRU", "M3: minGRU")
         .replace("M4_CONT_MINGRU_CT", "M4: minGRU-CT")
         .replace("M4b_INT8_DELTA_MINGRU_CT", "M4b: Q8-ΔLiquidCT")
         .replace("M5_DENSE_CFC", "M5: Dense CfC")
         .replace("M6_SPARSE_NCP_CFC", "M6: NCP-CfC")
         .replace("M7a_TERNARY_DELTA_NCP_CFC", "M7a: 1.58b-ΔCfC")
         .replace("M7_INT8_DELTA_NCP_CFC_PID", "M7: Q8-ΔCfC v1")
         .replace("M7b_H4B_INT8_DELTA_NCP_CFC_PID", "M7b: Q8-ΔCfC H4b")
        for m in models
    ]

    # Figure 1: Accuracy vs Battery Energy Pareto Frontier (log uJ/hr vs Overall & TKCR)
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.2), dpi=160)
    fig.patch.set_facecolor("#0e131d")
    for ax in axes:
        ax.set_facecolor("#151d2e")
        ax.tick_params(colors="#cbd5e1", labelsize=8.5)
        for sp in ax.spines.values():
            sp.set_color("#334155")
        ax.grid(True, linestyle="--", alpha=0.25, color="#64748b")

    energies = [max(0.5, tbl[m]["est_energy_uj_per_hr"]) for m in models]
    overalls = [tbl[m]["overall_immune_ml_score_pct"] for m in models]
    tkcrs = [tbl[m]["temporal_killchain_recall_pct"] for m in models]
    beeps = [tbl[m]["battery_energy_efficiency_pct"] for m in models]
    palette = ["#94a3b8", "#f59e0b", "#ef4444", "#a855f7", "#38bdf8", "#60a5fa", "#2dd4bf", "#facc15", "#fb923c", "#10b981", "#22c55e", "#e879f9"]
    colors = [palette[i % len(palette)] for i in range(len(models))]

    axes[0].scatter(energies, overalls, s=110, c=colors, edgecolors="#f8fafc", linewidths=0.8, zorder=4)
    for x, y, lbl in zip(energies, overalls, short):
        axes[0].annotate(lbl, (x, y), xytext=(5, 4), textcoords="offset points", color="#e2e8f0", fontsize=7.8)
    axes[0].set_xscale("log")
    axes[0].set_xlabel("Estimated Architectural Energy per 100-Proc Battery Hour (μJ/hr, log ↓)", color="#cbd5e1")
    axes[0].set_ylabel("8-Metric Composite Score (% ↑)", color="#cbd5e1")
    axes[0].set_title("Pareto Frontier: Defense Efficacy vs. Battery Energy (Horowitz 45nm)", color="#f8fafc", fontsize=10.5)
    axes[0].invert_xaxis()  # Right = lower energy (better!)

    # Panel 2: Multi-metric grouped bar comparison of key models
    x_idx = range(len(models))
    w = 0.26
    axes[1].bar([i - w for i in x_idx], tkcrs, width=w, label="TKCR Recall %", color="#38bdf8")
    axes[1].bar(list(x_idx), [tbl[m]["healing_blast_reduction_pct"] for m in models], width=w, label="Healing HEBG %", color="#22c55e")
    axes[1].bar([i + w for i in x_idx], beeps, width=w, label="Battery BEEP %", color="#f59e0b")
    axes[1].set_xticks(list(x_idx))
    axes[1].set_xticklabels(short, rotation=32, ha="right", fontsize=7.8)
    axes[1].set_ylim(0, 108)
    axes[1].set_ylabel("Score (% ↑)", color="#cbd5e1")
    axes[1].set_title("Kill-Chain Recall, Closed-Loop Healing & Battery Efficiency", color="#f8fafc", fontsize=10.5)
    axes[1].legend(facecolor="#0e131d", edgecolor="#334155", labelcolor="#e2e8f0", fontsize=8)

    plt.tight_layout()
    out1 = FIG_DIR / "s4_pareto_and_metrics.png"
    fig.savefig(out1, dpi=160)
    plt.close(fig)
    print(f"Wrote {out1}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
