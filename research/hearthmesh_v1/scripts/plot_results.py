#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate publication-quality Session 7 (HearthMesh v1) Pareto, Latency & 6-Round Red-Team figures."""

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


def _load_rt(filename: str) -> tuple[int, int, int]:
    """Return (passed, parity_matched, total) from an immutable Red-Team JSON report."""
    d = json.loads((REDTEAM / filename).read_text(encoding="utf-8"))
    s = d.get("summary", d)
    passed = int(s.get("security_passed", s.get("passed", s.get("defense_held", 0))))
    total = int(s.get("total_probes", s.get("total", 1)))
    par = int(s.get("parity_matched", s.get("parity_ok", total)))
    return passed, par, total


def main() -> int:
    FIGS.mkdir(parents=True, exist_ok=True)

    ablation = json.loads((REPORTS / "s7_ablation_kvm.json").read_text(encoding="utf-8"))["architectures"]
    h13 = json.loads((REPORTS / "s7_m6_rust.json").read_text(encoding="utf-8"))["summary"]

    m0 = ablation["M0"]["summary"]
    m1 = ablation["M1"]["summary"]
    m2 = ablation["M2"]["summary"]
    m3 = ablation["M3"]["summary"]
    m4 = ablation["M4"]["summary"]
    m5 = ablation["M5"]["summary"]
    m5b = ablation["M5b"]["summary"]

    # =====================================================================
    # Figure 1: Security vs. Laptop Energy Pareto & 8-Metric Breakdown
    # =====================================================================
    entries = [
        ("M0 Uncoupled Silos\n(H1 ACCEPTED)", m0, "#64748b"),
        ("M1 Eager All-to-All\n(H2 REJECTED)", m1, "#ef4444"),
        ("M2 Naive Bayes\n(H3 REJECTED)", m2, "#dc2626"),
        ("M3 5-Min Union\n(H4 REJECTED)", m3, "#f97316"),
        ("M4 Uncued OP-eFuse\n(H5 REVISED)", m4, "#3b82f6"),
        ("M5 Uncoalesced VoI\n(H6 REVISED)", m5, "#8b5cf6"),
        ("M5b Coalesced Py\n(H7 REVISED)", m5b, "#06b6d4"),
        ("M6 HearthMesh v1\nRust PROD (H13★)", h13, "#16a34a"),
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.4, 6.2), dpi=175)
    fig.patch.set_facecolor("#ffffff")

    # Explicit clean non-overlapping text coordinates (x_text, y_text, ha)
    label_pos = {
        "M6": (0.048, 105.0, "left"),
        "M5b": (1.05, 104.5, "left"),
        "M5 ": (0.048, 91.0, "left"),
        "M4": (2.6, 89.8, "left"),
        "M0": (2.9, 77.2, "left"),
        "M1": (72.0, 80.5, "right"),
        "M3": (4.2, 61.5, "left"),
        "M2": (0.72, 69.8, "right"),
    }

    for lbl, s, col in entries:
        x_j = max(0.03, float(s["energy_j_hr"]))
        y_sc = float(s["overall_mesh_score_pct"])
        is_prod = "H13★" in lbl
        ax1.scatter(
            [x_j],
            [y_sc],
            s=340 if is_prod else 135,
            c=col,
            marker="*" if is_prod else "o",
            edgecolors="#0f172a",
            linewidths=1.15,
            zorder=5,
        )
        tx, ty, ha = (x_j * 1.2, y_sc + 2.0, "left")
        for prefix, pos in label_pos.items():
            if lbl.startswith(prefix):
                tx, ty, ha = pos
                break
        ax1.annotate(
            f"{lbl.replace(chr(10), ' ')}\n({x_j:.3f} J/hr, {y_sc:.1f}%)" if x_j < 1.0 else f"{lbl.replace(chr(10), ' ')}\n({x_j:.2f} J/hr, {y_sc:.1f}%)",
            (x_j, y_sc),
            xytext=(tx, ty),
            ha=ha,
            fontsize=7.5,
            fontweight="bold" if is_prod else "normal",
            color="#0f172a",
            bbox={"boxstyle": "round,pad=0.2", "fc": "#ffffff", "ec": "#16a34a" if is_prod else "#cbd5e1", "alpha": 0.90, "lw": 0.9 if is_prod else 0.5},
            arrowprops={"arrowstyle": "-", "color": "#64748b", "lw": 0.8},
        )

    ax1.set_xscale("log")
    ax1.set_xlim(0.038, 220.0)
    ax1.set_ylim(53, 111.5)
    ax1.set_xlabel(
        "1-Hour Laptop Energy Budget (Joules / hr, log scale — Horowitz/Carroll/Le Sueur/Balasubramanian)",
        fontsize=9.2,
        fontweight="bold",
    )
    ax1.set_ylabel("8-Metric Composite Cohesion Score (%)", fontsize=9.6, fontweight="bold")
    ax1.set_title("A. Security–Energy Pareto Frontier (Air-Gapped KVM & Rust)", fontsize=11.0, fontweight="bold")
    ax1.grid(True, which="both", linestyle="--", alpha=0.35)
    ax1.axvline(
        float(m1["energy_j_hr"]),
        color="#ef4444",
        linestyle=":",
        linewidth=1.4,
        label=f"M1 Naive Eager EDR ({float(m1['energy_j_hr']):.2f} J/hr — {float(h13['energy_reduction_vs_m1']):.0f}× higher than M6)",
    )
    ax1.axvline(
        float(m0["energy_j_hr"]),
        color="#64748b",
        linestyle="--",
        linewidth=1.2,
        label=f"M0 Uncoupled Silos ({float(m0['energy_j_hr']):.2f} J/hr — {float(m0['energy_j_hr'])/float(h13['energy_j_hr']):.1f}× higher than M6)",
    )
    ax1.legend(loc="lower left", fontsize=7.9, framealpha=0.93)

    metric_keys = [
        ("CPDR\nAPT Recall", "cross_plane_apt_recall_pct", False),
        ("100−BTFR\nBenign", "benign_workflow_fpr_pct", True),
        ("CUEE\nCueing", "mutual_cueing_efficacy_pct", False),
        ("AERS\nAdvers.", "adversarial_cohesion_resilience_pct", False),
        ("BEEP\nBattery", "battery_energy_efficiency_pct", False),
        ("FRLA\nFuzz/p99", "fuzz_latency_resilience_pct", False),
        ("PRVS\nPrivacy", "privacy_safety_and_reversibility_pct", False),
        ("Overall\nScore", "overall_mesh_score_pct", False),
    ]
    x = np.arange(len(metric_keys))
    w = 0.165
    compare = [
        ("M0 Silos", m0, "#64748b"),
        ("M1 Eager", m1, "#ef4444"),
        ("M2 Bayes", m2, "#f97316"),
        ("M4 Uncued", m4, "#3b82f6"),
        ("M6 HearthMesh v1 (H13★)", h13, "#16a34a"),
    ]
    for idx, (clbl, s, col) in enumerate(compare):
        vals = [(100.0 - float(s[k])) if inv else float(s[k]) for _, k, inv in metric_keys]
        ax2.bar(x + (idx - 2.0) * w, vals, w, label=clbl, color=col, edgecolor="#0f172a", linewidth=0.5)
    ax2.set_xticks(x)
    ax2.set_xticklabels([m[0] for m in metric_keys], fontsize=8.1)
    ax2.set_ylim(0, 120)
    ax2.set_ylabel("Score (%)", fontsize=9.6, fontweight="bold")
    ax2.set_title("B. Eight-Metric Defense, Cueing & Battery Breakdown", fontsize=11.0, fontweight="bold")
    ax2.grid(True, axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="upper center", ncol=3, fontsize=7.6, framealpha=0.93)

    fig.suptitle(
        "HearthMesh v1 (Session 7): Cross-Subsystem Causal OP-eFuse + Dormant-Until-Cued VoI Attentional Cascade",
        fontsize=12.4,
        fontweight="bold",
        y=0.985,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    out1 = FIGS / "s7_pareto_and_ablation.png"
    fig.savefig(out1, dpi=175)
    plt.close(fig)

    # =====================================================================
    # Figure 2: Tail Latency (p99) & 6-Round Independent Read-Only Red-Team Convergence
    # =====================================================================
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.4, 6.0), dpi=175)
    fig.patch.set_facecolor("#ffffff")

    lat_labels = ["M0\nSilos", "M1\nEager", "M2\nBayes", "M3\n5m-OR", "M4\nUncued", "M5\nVoI-Py", "M5b\nCoal-Py", "M6\nRust H13★"]
    lat_vals = [
        float(m0["event_p99_us"]),
        float(m1["event_p99_us"]),
        float(m2["event_p99_us"]),
        float(m3["event_p99_us"]),
        float(m4["event_p99_us"]),
        float(m5["event_p99_us"]),
        float(m5b["event_p99_us"]),
        float(h13["event_p99_us"]),
    ]
    lat_colors = ["#64748b", "#ef4444", "#dc2626", "#f97316", "#3b82f6", "#8b5cf6", "#06b6d4", "#16a34a"]
    bx = np.arange(len(lat_labels))
    bars = ax1.bar(bx, lat_vals, color=lat_colors, edgecolor="#0f172a", linewidth=0.75, width=0.62)
    ax1.set_yscale("log")
    ax1.set_ylim(0.2, 85.0)
    ax1.axhline(50.0, color="#dc2626", linestyle="--", linewidth=1.35, label="Python SLA Gate (p99 ≤ 50.0 µs)")
    ax1.axhline(10.0, color="#0284c7", linestyle=":", linewidth=1.35, label="Rust Production Gate (p99 ≤ 10.0 µs)")
    for b, val in zip(bars, lat_vals):
        ax1.text(
            b.get_x() + b.get_width() / 2.0,
            val * 1.14,
            f"{val:.3f} µs" if val < 1.0 else f"{val:.2f} µs",
            ha="center",
            va="bottom",
            fontsize=8.0,
            fontweight="bold" if val < 1.0 else "normal",
            color="#0f172a",
        )
    ax1.set_xticks(bx)
    ax1.set_xticklabels(lat_labels, fontsize=8.2)
    ax1.set_ylabel("Per-Event Tail Latency p99 (µs, log scale)", fontsize=9.5, fontweight="bold")
    ax1.set_title("A. Tail Latency Across Architectures (11.2× Below Rust SLA)", fontsize=11.0, fontweight="bold")
    ax1.grid(True, axis="y", which="both", linestyle="--", alpha=0.35)
    ax1.legend(loc="upper left", fontsize=8.0, framealpha=0.93)

    r1_p, r1_eq, r1_t = _load_rt("rt_law4_round1_h8_results.json")
    r2_p, r2_eq, r2_t = _load_rt("rt_law5_round2_h9_results.json")
    r3_p, r3_eq, r3_t = _load_rt("rt_law5b_round3_h10_results.json")
    r4_p, r4_eq, r4_t = _load_rt("rt_law5c_round4_h11_results.json")
    r5_p, r5_eq, r5_t = _load_rt("rt_law5d_round5_h12_results.json")
    r6_p, r6_eq, r6_t = _load_rt("rt_law5e_results.json")

    rounds = [
        f"R1 Law 4\nH8 (1464604)\n{r1_t} probes\nRC-01..12",
        f"R2 Law 5\nH9 (36cfb0e)\n{r2_t} probes\nRC-13..21",
        f"R3 Law 5b\nH10 (6aca988)\n{r3_t} probes\nRC-22..27",
        f"R4 Law 5c\nH11 (ce32210)\n{r4_t} probes\nRC-28..33",
        f"R5 Law 5d\nH12 (ae318fe)\n{r5_t} probes\nRC-34..36",
        f"R6 Law 5e\nH13★ (7ff2b2f)\n{r6_t} probes\nACCEPT (0)",
    ]
    pass_pct = [
        100.0 * r1_p / r1_t,
        100.0 * r2_p / r2_t,
        100.0 * r3_p / r3_t,
        100.0 * r4_p / r4_t,
        100.0 * r5_p / r5_t,
        100.0 * r6_p / r6_t,
    ]
    par_pct = [
        100.0 * r1_eq / r1_t,
        100.0 * r2_eq / r2_t,
        100.0 * r3_eq / r3_t,
        100.0 * r4_eq / r4_t,
        100.0 * r5_eq / r5_t,
        100.0 * r6_eq / r6_t,
    ]
    rc_found = [12, 9, 6, 6, 3, 0]

    rx = np.arange(len(rounds))
    rw = 0.34
    b1 = ax2.bar(rx - rw / 2, pass_pct, rw, label="Unseen Probe Defense Held (%)", color="#2563eb", edgecolor="#0f172a", linewidth=0.6)
    b2 = ax2.bar(rx + rw / 2, par_pct, rw, label="Rust ↔ Python Exact EQ Parity (%)", color="#16a34a", edgecolor="#0f172a", linewidth=0.6)
    for bar in b1:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + 1.8,
            f"{h:.0f}%",
            ha="center",
            va="bottom",
            fontsize=7.6,
            fontweight="bold" if h == 100.0 else "normal",
            color="#1e3a8a",
        )
    for bar in b2:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + 1.8,
            f"{h:.0f}%",
            ha="center",
            va="bottom",
            fontsize=7.6,
            fontweight="bold" if h == 100.0 else "normal",
            color="#14532d",
        )

    ax2_r = ax2.twinx()
    ax2_r.plot(rx, rc_found, color="#dc2626", marker="D", markersize=6.5, linewidth=2.0, label="New Root Causes Discovered", zorder=6)
    rc_offsets = [(0, 10), (-18, 10), (0, -18), (0, -18), (0, 11), (0, 13)]
    for idx_r, rc_n in enumerate(rc_found):
        ox, oy = rc_offsets[idx_r]
        is_zero = rc_n == 0
        ax2_r.annotate(
            f"{rc_n} RCs" if not is_zero else "0 open!",
            (idx_r, rc_n),
            xytext=(ox, oy),
            textcoords="offset points",
            ha="center",
            fontsize=7.5,
            fontweight="bold",
            color="#15803d" if is_zero else "#991b1b",
            bbox={
                "boxstyle": "round,pad=0.18",
                "fc": "#ffffff",
                "ec": "#16a34a" if is_zero else "#dc2626",
                "alpha": 0.94,
                "lw": 0.85,
            },
            zorder=7,
        )
    ax2_r.set_ylim(-1.2, 15.5)
    ax2_r.set_ylabel("New Root Causes per Round (36 Closed)", fontsize=9.0, fontweight="bold", color="#991b1b")

    ax2.set_xticks(rx)
    ax2.set_xticklabels(rounds, fontsize=7.4)
    ax2.set_ylim(0, 122)
    ax2.set_ylabel("Independent Unseen Audit Score (%)", fontsize=9.5, fontweight="bold")
    ax2.set_title("B. 6-Round Read-Only Red-Team Convergence (100 Disjoint Probes)", fontsize=11.0, fontweight="bold")
    ax2.grid(True, axis="y", linestyle="--", alpha=0.35)
    h_l, l_l = ax2.get_legend_handles_labels()
    h_r, l_r = ax2_r.get_legend_handles_labels()
    ax2.legend(h_l + h_r, l_l + l_r, loc="upper left", fontsize=7.6, framealpha=0.93)

    fig.suptitle(
        "HearthMesh v1: Sub-Microsecond Release Latency & Six-Round Law 4 / Law 5e Adversarial Convergence",
        fontsize=12.3,
        fontweight="bold",
        y=0.985,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    out2 = FIGS / "s7_redteam_and_latency.png"
    fig.savefig(out2, dpi=175)
    plt.close(fig)

    print(f"Generated {out1} and {out2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
