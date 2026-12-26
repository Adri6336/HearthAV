#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate publication-grade figures from Session 4 HearthImmune ML v2 ablation & Law 4/5 audits."""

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

LABEL_MAP: dict[str, str] = {
    "M0_PROD_ADAPTIVE_AE": "M0: Prod AE",
    "M1_ONLINEHD": "M1: OnlineHD",
    "M2_DENSE_LTC_ODE6": "M2: LTC-ODE6",
    "M3_DISCRETE_MINGRU": "M3: minGRU",
    "M4_CONT_MINGRU_CT": "M4: minGRU-CT",
    "M5_DENSE_CFC": "M5: Dense CfC",
    "M6_SPARSE_NCP_CFC": "M6: NCP-CfC",
    "M7a_TERNARY_DELTA_NCP_CFC": "M7a: 1.58b-ΔCfC",
    "M7_INT8_DELTA_NCP_CFC_PID": "M7: Q8-ΔCfC v1",
    "M4b_INT8_DELTA_MINGRU_CT": "M4b: Q8-ΔLiquidCT",
    "M7b_H4B_INT8_DELTA_NCP_CFC_PID": "M7b: Q8-ΔCfC H4b",
    "M8_H7_DUAL_MONOTONE_LIQUID_CT": "M8: H7 DualMono",
    "M9B_H7B_4PILLAR_NCP_MONOTONE_LIQUID_CT": "M9b: H7b 4-Pillar",
    "M10_H7C_SMOOTH_DUAL_STAGE_NCP_LIQUID": "M10: H7c Smooth",
    "M10B_H7D_ACTIVE_GATED_NCP_LIQUID": "M10b: H7d ActGate",
    "M10C_H7E_IMPULSE_BOUNDED_NCP_LIQUID": "M10c: H7e Impulse",
    "M10D_H7F_BATEMAN_NCP_LIQUID": "M10d: H7f Bateman",
    "M10E_H7G_ZERO_EQ_BATEMAN_NCP_LIQUID": "M10e: H7g ZeroEq",
    "M10F_H7H_ZERO_EQ_BATEMAN_NCP_LIQUID": "M10f★ (Law 5h ACCEPT)",
}


def main() -> int:
    ablation_path = REPORTS_DIR / "s4_ablation_matrix.json"
    if not ablation_path.is_file():
        print(f"Missing {ablation_path}", flush=True)
        return 1
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    data = json.loads(ablation_path.read_text(encoding="utf-8"))
    tbl = data["summary_table"]

    # Curate representative milestones for clean non-overlapping plots
    pareto_keys = [
        k for k in (
            "M0_PROD_ADAPTIVE_AE",
            "M1_ONLINEHD",
            "M2_DENSE_LTC_ODE6",
            "M3_DISCRETE_MINGRU",
            "M4_CONT_MINGRU_CT",
            "M5_DENSE_CFC",
            "M6_SPARSE_NCP_CFC",
            "M7a_TERNARY_DELTA_NCP_CFC",
            "M7_INT8_DELTA_NCP_CFC_PID",
            "M4b_INT8_DELTA_MINGRU_CT",
            "M9B_H7B_4PILLAR_NCP_MONOTONE_LIQUID_CT",
            "M10F_H7H_ZERO_EQ_BATEMAN_NCP_LIQUID",
        )
        if k in tbl
    ]
    bar_keys = [
        k for k in (
            "M0_PROD_ADAPTIVE_AE",
            "M1_ONLINEHD",
            "M2_DENSE_LTC_ODE6",
            "M5_DENSE_CFC",
            "M6_SPARSE_NCP_CFC",
            "M7a_TERNARY_DELTA_NCP_CFC",
            "M4b_INT8_DELTA_MINGRU_CT",
            "M9B_H7B_4PILLAR_NCP_MONOTONE_LIQUID_CT",
            "M10D_H7F_BATEMAN_NCP_LIQUID",
            "M10F_H7H_ZERO_EQ_BATEMAN_NCP_LIQUID",
        )
        if k in tbl
    ]

    # Figure 1: Pareto Frontier & 4-Metric Milestone Comparison
    fig, axes = plt.subplots(1, 2, figsize=(14.5, 5.6), dpi=170)
    fig.patch.set_facecolor("#0e131d")
    for ax in axes:
        ax.set_facecolor("#151d2e")
        ax.tick_params(colors="#cbd5e1", labelsize=8.5)
        for sp in ax.spines.values():
            sp.set_color("#334155")
        ax.grid(True, linestyle="--", alpha=0.25, color="#64748b")

    palette = [
        "#94a3b8", "#f59e0b", "#ef4444", "#a855f7", "#38bdf8",
        "#60a5fa", "#2dd4bf", "#facc15", "#fb923c", "#818cf8",
        "#e879f9", "#22c55e",
    ]
    offsets = {
        "M0_PROD_ADAPTIVE_AE": (6, -12),
        "M1_ONLINEHD": (6, -4),
        "M2_DENSE_LTC_ODE6": (6, -12),
        "M3_DISCRETE_MINGRU": (10, -2),
        "M4_CONT_MINGRU_CT": (6, 13),
        "M5_DENSE_CFC": (6, -12),
        "M6_SPARSE_NCP_CFC": (6, -16),
        "M7a_TERNARY_DELTA_NCP_CFC": (6, -12),
        "M7_INT8_DELTA_NCP_CFC_PID": (8, 4),
        "M4b_INT8_DELTA_MINGRU_CT": (-102, 9),
        "M9B_H7B_4PILLAR_NCP_MONOTONE_LIQUID_CT": (-108, -2),
        "M10F_H7H_ZERO_EQ_BATEMAN_NCP_LIQUID": (-82, -62),
    }

    for idx, k in enumerate(pareto_keys):
        x = max(0.5, tbl[k]["est_energy_uj_per_hr"])
        y = tbl[k]["overall_immune_ml_score_pct"]
        is_champ = (k == "M10F_H7H_ZERO_EQ_BATEMAN_NCP_LIQUID")
        axes[0].scatter(
            [x], [y],
            s=260 if is_champ else 105,
            marker="*" if is_champ else "o",
            c="#22c55e" if is_champ else palette[idx % len(palette)],
            edgecolors="#f8fafc",
            linewidths=1.2 if is_champ else 0.8,
            zorder=6 if is_champ else 4,
        )
        dx, dy = offsets.get(k, (6, 4))
        ann_kwargs: dict[str, object] = {
            "xytext": (dx, dy),
            "textcoords": "offset points",
            "color": "#4ade80" if is_champ else "#e2e8f0",
            "fontweight": "bold" if is_champ else "normal",
            "fontsize": 8.4 if is_champ else 7.6,
        }
        if is_champ:
            ann_kwargs["arrowprops"] = {
                "arrowstyle": "->",
                "color": "#4ade80",
                "lw": 1.3,
                "shrinkA": 2,
                "shrinkB": 8,
            }
            ann_kwargs["bbox"] = {
                "boxstyle": "round,pad=0.25",
                "facecolor": "#0e131d",
                "edgecolor": "#22c55e",
                "alpha": 0.92,
            }
        axes[0].annotate(LABEL_MAP.get(k, k), (x, y), **ann_kwargs)

    axes[0].set_xscale("log")
    axes[0].set_xlim(1100, 9.5)  # Right = lower energy (better!)
    axes[0].set_ylim(67, 102.5)
    axes[0].set_xlabel("Estimated Architectural Energy per 100-Proc Battery Hour (μJ/hr, log ↓)", color="#cbd5e1")
    axes[0].set_ylabel("8-Metric KVM Composite Score (% ↑)", color="#cbd5e1")
    axes[0].set_title("Pareto Frontier: Efficacy vs. Battery Energy (Horowitz 45nm, KVM Verified)", color="#f8fafc", fontsize=10.5)

    # Panel 2: Key Milestone Metric Breakdown
    x_idx = list(range(len(bar_keys)))
    w = 0.20
    axes[1].bar([i - 1.5 * w for i in x_idx], [tbl[k]["temporal_killchain_recall_pct"] for k in bar_keys], width=w, label="TKCR Recall %", color="#38bdf8")
    axes[1].bar([i - 0.5 * w for i in x_idx], [tbl[k]["irregular_dt_robustness_pct"] for k in bar_keys], width=w, label="IDTR Irreg-Δt %", color="#a855f7")
    axes[1].bar([i + 0.5 * w for i in x_idx], [tbl[k]["healing_blast_reduction_pct"] for k in bar_keys], width=w, label="Healing HEBG %", color="#22c55e")
    axes[1].bar([i + 1.5 * w for i in x_idx], [tbl[k]["battery_energy_efficiency_pct"] for k in bar_keys], width=w, label="Battery BEEP %", color="#f59e0b")
    axes[1].set_xticks(x_idx)
    axes[1].set_xticklabels([LABEL_MAP.get(k, k) for k in bar_keys], rotation=32, ha="right", fontsize=7.6)
    axes[1].set_ylim(0, 118)
    axes[1].set_ylabel("Score (% ↑)", color="#cbd5e1")
    axes[1].set_title("Kill-Chain Recall, Irregular-Δt, Closed-Loop Healing & Battery Score", color="#f8fafc", fontsize=10.5)
    axes[1].legend(facecolor="#0e131d", edgecolor="#334155", labelcolor="#e2e8f0", fontsize=7.8, ncol=4, loc="upper center")

    plt.tight_layout()
    out1 = FIG_DIR / "s4_pareto_and_metrics.png"
    fig.savefig(out1, dpi=170)
    plt.close(fig)

    # Figure 2: 8-Round Scientific Law 4/5 Red-Team Falsification & Sparsity Progression
    rounds = [
        "H6\n(M4b)", "Law 5\n(M8)", "Law 5b\n(M9b)", "Law 5c\n(M10)",
        "Law 5d\n(M10b)", "Law 5e\n(M10c)", "Law 5f\n(M10d)", "Law 5g\n(M10e)", "Law 5h★\n(M10f)",
    ]
    cum_probes = [50, 75, 96, 116, 136, 156, 172, 186, 200]
    crit_high_held_pct = [26.0, 76.0, 86.5, 92.2, 95.6, 92.9, 98.8, 98.9, 100.0]
    nnz_counts = [512, 312, 210, 177, 177, 177, 160, 160, 150]

    fig2, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.0, 4.8), dpi=170)
    fig2.patch.set_facecolor("#0e131d")
    for ax in (ax1, ax2):
        ax.set_facecolor("#151d2e")
        ax.tick_params(colors="#cbd5e1", labelsize=8.3)
        for sp in ax.spines.values():
            sp.set_color("#334155")
        ax.grid(True, linestyle="--", alpha=0.25, color="#64748b")

    rx = list(range(len(rounds)))
    bars = ax1.bar(rx, cum_probes, width=0.55, color="#1e3a5f", edgecolor="#38bdf8", linewidth=1.0, label="Cumulative Adversarial Probes")
    ax1_r = ax1.twinx()
    ax1_r.plot(rx, crit_high_held_pct, color="#22c55e", marker="o", linewidth=2.4, markersize=7, label="Non-Dominated Crit/High Pass Rate %")
    ax1_r.scatter([8], [100.0], s=210, marker="*", color="#4ade80", edgecolors="#f8fafc", zorder=6)
    ax1_r.set_ylim(0, 112)
    ax1_r.set_ylabel("Crit/High Hold Rate (% ↑)", color="#4ade80")
    ax1_r.tick_params(colors="#4ade80", labelsize=8.3)
    ax1.set_xticks(rx)
    ax1.set_xticklabels(rounds, fontsize=7.6)
    ax1.set_ylabel("Cumulative Adversarial Probes", color="#38bdf8")
    ax1.set_title("8-Round Independent Read-Only Red-Team Hardening (Law 4 & Law 5)", color="#f8fafc", fontsize=10.3)
    ax1_r.annotate(
        "Law 5h ACCEPT\n194/194 Crit/High\n0 Safety Breaks",
        xy=(8, 100.0),
        xytext=(4.35, 44.0),
        color="#4ade80",
        fontweight="bold",
        fontsize=8.2,
        ha="center",
        bbox={
            "boxstyle": "round,pad=0.35",
            "facecolor": "#0e131d",
            "edgecolor": "#22c55e",
            "alpha": 0.94,
        },
        arrowprops={
            "arrowstyle": "->",
            "color": "#4ade80",
            "lw": 1.4,
            "shrinkA": 4,
            "shrinkB": 10,
        },
        zorder=8,
    )

    ax2.plot(rx, nnz_counts, color="#f59e0b", marker="s", linewidth=2.4, markersize=7, label="Non-Zero UINT8 Synapses (NNZ)")
    ax2.fill_between(rx, nnz_counts, color="#f59e0b", alpha=0.14)
    for i, n in enumerate(nnz_counts):
        ax2.annotate(str(n), (i, n), xytext=(0, 8), textcoords="offset points", ha="center", color="#fde68a", fontsize=8.0)
    ax2.set_xticks(rx)
    ax2.set_xticklabels(rounds, fontsize=7.6)
    ax2.set_ylim(0, 580)
    ax2.set_ylabel("Active Synaptic Weights (NNZ ↓)", color="#f59e0b")
    ax2.set_title("Simultaneous Structural Sparsification (81.48% Sparse, 804 B L1d)", color="#f8fafc", fontsize=10.3)

    plt.tight_layout()
    out2 = FIG_DIR / "s4_adversarial_progression.png"
    fig2.savefig(out2, dpi=170)
    plt.close(fig2)

    print(f"Wrote {out1} and {out2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
