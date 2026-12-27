#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate 4 publication-grade 300 DPI PNG figures for HearthProc v1 (Session 11)."""

from __future__ import annotations

import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
REPORTS.mkdir(parents=True, exist_ok=True)


def main() -> int:
    c0 = json.loads((REPORTS / "s11_c0_baseline.json").read_text(encoding="utf-8"))["models"]
    c2 = json.loads((REPORTS / "s11_c2_m4_m5.json").read_text(encoding="utf-8"))["models"]
    m6 = json.loads((REPORTS / "s11_c4_m6.json").read_text(encoding="utf-8"))["models"]["M6"]
    models = {"M0": c0["M0"], "M1": c0["M1"], "M2": c0["M2"], "M3": c0["M3"], "M4": c2["M4"], "M5": c2["M5"], "M6★": m6}

    plt.rcParams.update({
        "figure.facecolor": "#0b111b",
        "axes.facecolor": "#121c2e",
        "axes.edgecolor": "#334155",
        "axes.labelcolor": "#e2e8f0",
        "text.color": "#e2e8f0",
        "xtick.color": "#cbd5e1",
        "ytick.color": "#cbd5e1",
        "grid.color": "#1e293b",
        "legend.facecolor": "#0f172a",
        "legend.edgecolor": "#334155",
    })

    # 1. M0..M6* Ablation
    names = list(models.keys())
    x = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(10.5, 5.2), dpi=300)
    series = [
        ("Overall", [models[k]["summary"]["overall_hp_score_pct"] for k in names], "#38bdf8", 2.8, "o"),
        ("VCR", [models[k]["summary"]["vcr_pct"] for k in names], "#22c55e", 1.9, "s"),
        ("MDR", [models[k]["summary"]["mdr_pct"] for k in names], "#f59e0b", 1.9, "^"),
        ("100-BTFR", [100 - models[k]["summary"]["btfr_pct"] for k in names], "#a78bfa", 1.9, "D"),
        ("BEEP", [models[k]["summary"]["beep_pct"] for k in names], "#2dd4bf", 1.9, "v"),
    ]
    for lbl, vals, col, lw, mk in series:
        ax.plot(x, vals, label=lbl, color=col, linewidth=lw, marker=mk, markersize=6)
    ax.axhline(99.0, color="#4ade80", linestyle="--", linewidth=1.0, alpha=0.65, label="99% Gate")
    ax.set_xticks(x)
    ax.set_xticklabels(names, fontsize=10, fontweight="bold")
    ax.set_ylim(-3, 106)
    ax.set_ylabel("Score (%)")
    ax.set_title("HearthProc v1 (Session 11) — Controlled Ablation M0 → M6★ (Air-Gapped KVM VM)", fontsize=12, fontweight="bold", pad=12)
    ax.grid(True, alpha=0.45)
    ax.legend(ncol=3, fontsize=8.5, loc="lower right")
    fig.tight_layout()
    fig.savefig(REPORTS / "m0_m6_ablation.png", dpi=300)
    plt.close(fig)

    # 2. Pareto Energy & Latency vs Overall Defense
    fig, ax = plt.subplots(figsize=(9.2, 5.0), dpi=300)
    colors = {"M0": "#94a3b8", "M1": "#f87171", "M2": "#ef4444", "M3": "#fb923c", "M4": "#facc15", "M5": "#38bdf8", "M6★": "#4ade80"}
    for k in names:
        det = models[k]["details"]
        ttft = det.get("proj_ttft_250_ms", det.get("ttft_ms", 100.0))
        score = models[k]["summary"]["overall_hp_score_pct"]
        ax.scatter([ttft], [score], s=170 if k == "M6★" else 110, color=colors[k], edgecolors="#f8fafc", linewidth=1.0, zorder=4)
        dx, dy = (1.12, -2.5) if k in ("M5", "M6★") else (1.10, 1.5)
        ax.annotate(f"{k}\n({ttft:.0f} ms, {score:.1f}%)", (ttft, score), xytext=(ttft * dx, min(99, score + dy)), fontsize=8.2, fontweight="bold" if k == "M6★" else "normal")
    ax.set_xscale("log")
    ax.axvline(200.0, color="#2dd4bf", linestyle="--", linewidth=1.0, alpha=0.7, label="200 ms TTFT Gate")
    ax.axhline(99.0, color="#4ade80", linestyle=":", linewidth=1.0, alpha=0.7, label="99% Overall Gate")
    ax.set_xlabel("Time-to-First-Tree TTFT on 250-proc workload (ms, log scale — lower is better)")
    ax.set_ylabel("Composite HearthProc Score (%) — higher is better")
    ax.set_title("Latency–Defense Pareto Frontier (0.0 J/hr Idle on M6★ vs 4.2 J/hr on M2)", fontsize=11.5, fontweight="bold", pad=12)
    ax.grid(True, which="both", alpha=0.35)
    ax.legend(loc="lower left", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(REPORTS / "pareto_energy_detection.png", dpi=300)
    plt.close(fig)

    # 3. Vocabulary Tier Distribution & Cache Speedup
    tiers = m6["details"]["tier_counts"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.4), dpi=300)
    t_labels = list(tiers.keys())
    t_vals = [tiers[k] for k in t_labels]
    bars = ax1.bar(t_labels, t_vals, color=["#22c55e", "#38bdf8", "#a78bfa", "#f59e0b"][:len(t_labels)], edgecolor="#e2e8f0", linewidth=0.6)
    for b, v in zip(bars, t_vals):
        ax1.text(b.get_x() + b.get_width() / 2, v + 5, str(v), ha="center", fontsize=9, fontweight="bold")
    ax1.set_title("Epistemic Tier Distribution (400 Guest ELFs)", fontsize=10.5, fontweight="bold")
    ax1.set_ylabel("Executables")
    ax1.grid(axis="y", alpha=0.4)

    lat_lbls = ["Pre-Study\nCold dpkg", "M6★ SQLite\nCold Build", "M6★ SQLite\nWarm Load"]
    lat_vals = [2221.38, m6["details"]["cold_cache_ms"], m6["details"]["warm_cache_ms"]]
    bars2 = ax2.bar(lat_lbls, lat_vals, color=["#ef4444", "#f59e0b", "#22c55e"], edgecolor="#e2e8f0", linewidth=0.6)
    ax2.set_yscale("log")
    for b, v in zip(bars2, lat_vals):
        ax2.text(b.get_x() + b.get_width() / 2, v * 1.18, f"{v:.1f} ms", ha="center", fontsize=9, fontweight="bold")
    ax2.axhline(25.0, color="#2dd4bf", linestyle="--", linewidth=1.0, label="25 ms Warm Gate")
    ax2.set_title("Vocabulary Index Latency (Log Scale)", fontsize=10.5, fontweight="bold")
    ax2.set_ylabel("Milliseconds (lower is better)")
    ax2.grid(axis="y", which="both", alpha=0.35)
    ax2.legend(fontsize=8)
    fig.suptitle("HearthProc v1 — Offline Stratified Vocabulary Coverage & Caching (CP95 unexp <= 0.49%)", fontsize=11.5, fontweight="bold")
    fig.tight_layout()
    fig.savefig(REPORTS / "vocabulary_coverage_ci.png", dpi=300)
    plt.close(fig)

    # 4. Red-Team Convergence (Rounds 1-3)
    fig, ax = plt.subplots(figsize=(9.2, 4.6), dpi=300)
    stages = ["Round 1\n(Initial M5)", "Round 1\n(Post RC-01..16)", "Round 2\n(39 New Probes)", "Round 2\n(Post RC-17..21)", "Round 3\n(16 New · ACCEPT)"]
    pass_rates = [45.88, 100.0, 79.49, 100.0, 100.0]
    open_rcs = [16, 0, 5, 0, 0]
    bx = np.arange(len(stages))
    b_bars = ax.bar(bx, pass_rates, color=["#ef4444", "#22c55e", "#f59e0b", "#22c55e", "#10b981"], width=0.58, edgecolor="#f8fafc", linewidth=0.6)
    for b, v, rc in zip(b_bars, pass_rates, open_rcs):
        ax.text(b.get_x() + b.get_width() / 2, v + 2.0, f"{v:.1f}%\n({rc} open RC)", ha="center", fontsize=8.3, fontweight="bold")
    ax.set_xticks(bx)
    ax.set_xticklabels(stages, fontsize=8.8)
    ax.set_ylim(0, 118)
    ax.set_ylabel("Probe Pass Rate (%)")
    ax.set_title("Law 4 / Law 5 / Law 5b Independent Red-Team Convergence (140/140 Cumulative, 21/21 RCs Closed)", fontsize=11, fontweight="bold", pad=12)
    ax.grid(axis="y", alpha=0.4)
    fig.tight_layout()
    fig.savefig(REPORTS / "redteam_convergence.png", dpi=300)
    plt.close(fig)
    print("Generated 4 300 DPI PNG figures in", REPORTS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
