#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate 4 publication-grade 300-DPI PNG figures for LunaTUI v1 (Session 15)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

RESEARCH_ROOT = Path(__file__).resolve().parents[1]
REPORTS = RESEARCH_ROOT / "reports"
sys.path.insert(0, str(RESEARCH_ROOT.parents[1] / "HearthAV" / "src" / "desktop_ui"))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

import installer_tui_luna as luna


def _load(rel: str) -> dict:
    return json.loads((REPORTS / rel).read_text(encoding="utf-8"))


def fig1_kpi_progression() -> None:
    c0 = _load("c0_kvm/c0_baseline.json")["summary"]
    c1 = _load("c1_kvm/c1_luna_v1.json")["summary"]
    m6 = _load("m6_final/m6_final.json")["summary"]
    keys = [
        ("composite_pct", "Composite"), ("probe_pct", "PROBE"), ("diff_pct", "DIFF"),
        ("aesth_pct", "AESTH"), ("reflow_pct", "REFLOW"), ("power_pct", "POWER"),
        ("interact_pct", "INTERACT"), ("compat_pct", "COMPAT"), ("sec_zreg_pct", "SEC_ZREG"),
    ]
    labels = [lbl for _, lbl in keys]
    x = np.arange(len(labels))
    w = 0.26
    fig, ax = plt.subplots(figsize=(11.5, 4.8), dpi=300)
    ax.bar(x - w, [c0[k] for k, _ in keys], w, label="C0 Baseline", color="#64748b")
    ax.bar(x, [c1[k] for k, _ in keys], w, label="C1 LunaTUI v1 (pre-RT)", color="#3b82f6")
    ax.bar(x + w, [m6[k] for k, _ in keys], w, label="M6* Final (post-RT2)", color="#16620f")
    ax.set_ylabel("Score (%)")
    ax.set_ylim(0, 114)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9, fontweight="bold")
    ax.set_title("LunaTUI v1 (Session 15) — KVM VM KPI Progression (C0 -> C1 -> M6*)", fontsize=12, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper left", frameon=True)
    for i, (k, _) in enumerate(keys):
        ax.text(i + w, m6[k] + 1.8, f"{m6[k]:.0f}", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#16620f")
    fig.tight_layout()
    fig.savefig(REPORTS / "fig1_kpi_progression.png", dpi=300)
    plt.close(fig)


def fig2_bytes_and_reflow_pareto() -> None:
    c0 = _load("c0_kvm/c0_baseline.json")["summary"]
    m6 = _load("m6_final/m6_final.json")["summary"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.2), dpi=300)

    ax1.bar(["Full-Frame\n(C0)", "Diff + Mode 2026\n(M6*)"], [1.0, 1.0 / m6["diff_byte_ratio"]], color=["#94a3b8", "#0648cf"])
    ax1.set_ylabel("Normalized Bytes / Tick")
    ax1.set_title(f"Differential Emission ({m6['diff_byte_ratio']:.2f}x Reduction)", fontweight="bold")
    ax1.set_ylim(0, 1.2)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.text(0, 1.03, "1.00x (100%)", ha="center", fontweight="bold", fontsize=9)
    ax1.text(1, 1.0 / m6["diff_byte_ratio"] + 0.04, f"{100.0/m6['diff_byte_ratio']:.1f}%", ha="center", fontweight="bold", fontsize=9, color="#0648cf")

    vals = [c0["reflow_p99_ms"], m6["reflow_p99_ms"], 16.0]
    ax2.bar(["C0 DC Stall\n(No SIGWINCH fd)", "M6* Live\ncmd_run()", "16 ms Frame\nBudget"], vals, color=["#992b20", "#16620f", "#d97706"])
    ax2.set_yscale("log")
    ax2.set_ylabel("Resize-to-Frame Latency p99 (ms, log scale)")
    ax2.set_title(f"SIGWINCH Reflow ({c0['reflow_p99_ms']/m6['reflow_p99_ms']:.1f}x Faster)", fontweight="bold")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    for i, v in enumerate(vals):
        ax2.text(i, v * 1.25, f"{v:.1f} ms", ha="center", fontweight="bold", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(REPORTS / "fig2_bytes_and_reflow_pareto.png", dpi=300)
    plt.close(fig)


def fig3_wcag_contrast_and_tiers() -> None:
    checks = luna.verify_luna_contrast(5.05)
    names = [n.replace("_", " ") for n, _, _ in checks]
    ratios = [r for _, r, _ in checks]
    order = np.argsort(ratios)
    names = [names[i] for i in order]
    ratios = [ratios[i] for i in order]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 5.4), dpi=300, gridspec_kw={"width_ratios": [1.7, 1.0]})
    y = np.arange(len(names))
    ax1.barh(y, ratios, color=["#16620f" if r >= 5.05 else "#992b20" for r in ratios], height=0.72)
    ax1.axvline(4.5, color="#d97706", linestyle=":", linewidth=1.3, label="WCAG 2.2 AA (4.5:1)")
    ax1.axvline(5.05, color="#064cca", linestyle="--", linewidth=1.5, label="HearthAV Floor (5.05:1)")
    ax1.set_yticks(y)
    ax1.set_yticklabels(names, fontsize=7.2)
    ax1.set_xlabel("WCAG 2.2 Contrast Ratio (:1)")
    ax1.set_title("LunaTUI v1 Live Token Contrast Audit (22 Pairs)", fontweight="bold")
    ax1.legend(loc="lower right", fontsize=8)
    ax1.grid(axis="x", linestyle="--", alpha=0.3)

    tiers = ["T4 Ultra\n(Kitty/Sixel)", "T3 Rich\n(TrueColor)", "T2 256c\n(Bayer 4x4)", "T1 16c/VT\n(ASCII safe)", "T0 Plain\n(NO_COLOR)"]
    counts = [3, 6, 4, 2, 4]
    ax2.barh(tiers[::-1], counts[::-1], color=["#64748b", "#475569", "#3b82f6", "#0648cf", "#16620f"])
    ax2.set_xlabel("Representative Linux / Legacy Environments")
    ax2.set_title("Five-Tier Graceful Degradation", fontweight="bold")
    ax2.grid(axis="x", linestyle="--", alpha=0.3)
    for i, c in enumerate(counts[::-1]):
        ax2.text(c + 0.1, i, str(c), va="center", fontweight="bold", fontsize=9)
    fig.tight_layout()
    fig.savefig(REPORTS / "fig3_wcag_contrast_and_tiers.png", dpi=300)
    plt.close(fig)


def fig4_redteam_convergence() -> None:
    stages = ["R1 Pre-Fix\n(48 probes)", "Post-H7\n(R1 Re-Verify)", "R2 Unseen Gen\n(24 probes)", "Post-RC2\n(Runtime Closed)"]
    passed = [33, 45, 18, 24]
    failed = [15, 3, 6, 0]
    labels_note = ["12 RCs", "3 harness\nnotes*", "6 RC2s", "0 real\ndefects"]
    x = np.arange(len(stages))
    fig, ax = plt.subplots(figsize=(9.2, 4.4), dpi=300)
    ax.bar(x, passed, color="#16620f", label="Pass")
    ax.bar(x, failed, bottom=passed, color="#992b20", label="Fail / Harness Note")
    for i, (p, f, note) in enumerate(zip(passed, failed, labels_note)):
        ax.text(i, p + f + 1.0, f"{p}/{p+f}\n({note})", ha="center", va="bottom", fontsize=8.5, fontweight="bold")
    ax.set_ylim(0, 60)
    ax.set_xticks(x)
    ax.set_xticklabels(stages, fontsize=9, fontweight="bold")
    ax.set_ylabel("Disjoint Adversarial Probes")
    ax.set_title("Law 4/5 Independent Red-Team Convergence (72 Unique Disjoint Probes)", fontweight="bold")
    ax.legend(loc="upper right")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(REPORTS / "fig4_redteam_convergence.png", dpi=300)
    plt.close(fig)


def main() -> int:
    fig1_kpi_progression()
    fig2_bytes_and_reflow_pareto()
    fig3_wcag_contrast_and_tiers()
    fig4_redteam_convergence()
    print("Generated 4 300-DPI PNG figures in", REPORTS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
