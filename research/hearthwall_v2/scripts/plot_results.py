#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate publication-quality Session 6 (HearthWall v2) Pareto, Latency & Red-Team figures."""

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

    c2 = json.loads((REPORTS / "s6_c2_h7_ablation.json").read_text(encoding="utf-8"))["results"]
    h11 = json.loads((REPORTS / "s6_c6_h11_rust_prod.json").read_text(encoding="utf-8"))["summary"]

    m0 = c2["M0"]["summary"]
    m1 = c2["M1"]["summary"]
    m2 = c2["M2"]["summary"]
    m3 = c2["M3"]["summary"]
    m4 = c2["M4"]["summary"]
    m5 = c2["M5"]["summary"]
    m5b = c2["M5b"]["summary"]

    # =====================================================================
    # Figure 1: Security vs. Battery Energy Pareto & 8-Metric Breakdown
    # =====================================================================
    entries = [
        ("M0 Baseline\n(H1 ACCEPTED)", m0, "#64748b"),
        ("M1 Naive IPS\n(H2 REJECTED)", m1, "#ef4444"),
        ("M2 Stateful Tarpit\n(H3 REJECTED)", m2, "#dc2626"),
        ("M3 Fast TRW\n(H4 REVISED)", m3, "#f59e0b"),
        ("M4 e-TRW-Sketch\n(H5 REVISED)", m4, "#3b82f6"),
        ("M5 EB-Mirage v1\n(H6 REVISED)", m5, "#8b5cf6"),
        ("M5b Py-Opt\n(H7 REVISED)", m5b, "#06b6d4"),
        ("M6 HearthWall v2\nRust PROD (H11★)", h11, "#16a34a"),
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.2, 6.1), dpi=170)
    fig.patch.set_facecolor("#ffffff")

    # (x_mult, y_delta, ha)
    offsets = {
        "M0": (1.16, 1.4, "left"),
        "M1": (1.16, -4.6, "left"),
        "M2": (1.02, 4.6, "center"),
        "M3": (0.82, -4.4, "right"),
        "M4": (1.18, -1.6, "left"),
        "M5 ": (1.18, -1.5, "left"),
        "M5b": (0.84, 0.2, "right"),
        "M6": (1.20, -3.5, "left"),
    }

    for lbl, s, col in entries:
        x_j = max(0.05, float(s["total_energy_j_hr"]))
        y_sc = float(s["overall_wall_score_pct"])
        is_prod = "H11★" in lbl
        ax1.scatter(
            [x_j],
            [y_sc],
            s=320 if is_prod else 135,
            c=col,
            marker="*" if is_prod else "o",
            edgecolors="#0f172a",
            linewidths=1.15,
            zorder=5,
        )
        dx, dy, ha = (1.15, 0.0, "left")
        for prefix, off in offsets.items():
            if lbl.startswith(prefix):
                dx, dy, ha = off
                break
        ax1.annotate(
            f"{lbl.replace(chr(10), ' ')}\n({x_j:.2f} J/hr, {y_sc:.1f}%)",
            (x_j, y_sc),
            xytext=(x_j * dx, y_sc + dy),
            ha=ha,
            fontsize=7.6,
            fontweight="bold" if is_prod else "normal",
            color="#0f172a",
            arrowprops={"arrowstyle": "-", "color": "#94a3b8", "lw": 0.7}
            if (is_prod or lbl.startswith(("M1", "M2", "M3", "M5b")))
            else None,
        )

    ax1.set_xscale("log")
    ax1.set_xlim(0.14, 280)
    ax1.set_ylim(49, 108)
    ax1.set_xlabel(
        "1-Hour Laptop Energy Budget (Joules / hr, log scale — Horowitz 2014 + Balasubramanian 2009)",
        fontsize=9.4,
        fontweight="bold",
    )
    ax1.set_ylabel("8-Metric Composite Firewall Score (%)", fontsize=9.6, fontweight="bold")
    ax1.set_title("A. Security–Energy Pareto Frontier (Air-Gapped KVM & Rust)", fontsize=11, fontweight="bold")
    ax1.grid(True, which="both", linestyle="--", alpha=0.35)
    ax1.axvline(
        float(m1["total_energy_j_hr"]),
        color="#ef4444",
        linestyle=":",
        linewidth=1.4,
        label=f"M1 Naive Userspace IPS ({float(m1['total_energy_j_hr']):.2f} J/hr — 66.4× higher than M6)",
    )
    ax1.axvline(
        float(m0["total_energy_j_hr"]),
        color="#64748b",
        linestyle="--",
        linewidth=1.2,
        label=f"M0 Baseline ({float(m0['total_energy_j_hr']):.2f} J/hr — 26.4× higher than M6)",
    )
    ax1.legend(loc="lower left", fontsize=8.0, framealpha=0.92)

    metric_keys = [
        ("APDR\nRecall", "apt_recon_detection_pct", False),
        ("100−BTFR\nBenign", "benign_workflow_fpr_pct", True),
        ("DCPE\nMirage", "deception_effectiveness_pct", False),
        ("SPOF\nResil.", "spoof_and_evasion_resilience_pct", False),
        ("BEEP\nBattery", "battery_energy_efficiency_pct", False),
        ("FRLA\nFuzz/p99", "fuzz_latency_resilience_pct", False),
        ("PRVS\nPrivacy", "privacy_safety_and_reversibility_pct", False),
        ("Overall\nScore", "overall_wall_score_pct", False),
    ]
    x = np.arange(len(metric_keys))
    w = 0.19
    compare = [
        ("M0 Baseline", m0, "#64748b"),
        ("M1 Naive IPS", m1, "#ef4444"),
        ("M2 Tarpit", m2, "#f97316"),
        ("M6 HearthWall v2 (H11★)", h11, "#16a34a"),
    ]
    for idx, (clbl, s, col) in enumerate(compare):
        vals = [(100.0 - float(s[k])) if inv else float(s[k]) for _, k, inv in metric_keys]
        ax2.bar(x + (idx - 1.5) * w, vals, w, label=clbl, color=col, edgecolor="#0f172a", linewidth=0.55)
    ax2.set_xticks(x)
    ax2.set_xticklabels([m[0] for m in metric_keys], fontsize=8.2)
    ax2.set_ylim(0, 118)
    ax2.set_ylabel("Score (%)", fontsize=9.6, fontweight="bold")
    ax2.set_title("B. Eight-Metric Defense, Deception & Battery Breakdown", fontsize=11, fontweight="bold")
    ax2.grid(True, axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="upper center", ncol=2, fontsize=8.0, framealpha=0.92)

    fig.suptitle(
        "HearthWall v2 (Session 6): Adaptive Stateful e-TRW-Sketch + Energy-Budgeted Cryptographic Mirage",
        fontsize=12.6,
        fontweight="bold",
        y=0.985,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    out1 = FIGS / "s6_pareto_and_ablation.png"
    fig.savefig(out1, dpi=170)
    plt.close(fig)

    # =====================================================================
    # Figure 2: Tail Latency (p99) & 4-Round Independent Read-Only Red-Team Convergence
    # =====================================================================
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.2, 5.9), dpi=170)
    fig.patch.set_facecolor("#ffffff")

    lat_labels = ["M0\nBase", "M1\nIPS", "M2\nTarpit", "M3\nTRW", "M4\nSketch", "M5\nMirage", "M5b\nPy-Opt", "M6\nRust H11★"]
    lat_vals = [
        float(m0["pkt_p99_us"]),
        float(m1["pkt_p99_us"]),
        float(m2["pkt_p99_us"]),
        float(m3["pkt_p99_us"]),
        float(m4["pkt_p99_us"]),
        float(m5["pkt_p99_us"]),
        float(m5b["pkt_p99_us"]),
        float(h11["pkt_p99_us"]),
    ]
    lat_colors = ["#64748b", "#ef4444", "#dc2626", "#f59e0b", "#3b82f6", "#8b5cf6", "#06b6d4", "#16a34a"]
    bx = np.arange(len(lat_labels))
    bars = ax1.bar(bx, lat_vals, color=lat_colors, edgecolor="#0f172a", linewidth=0.75, width=0.62)
    ax1.set_yscale("log")
    ax1.set_ylim(0.1, 350)
    ax1.axhline(25.0, color="#dc2626", linestyle="--", linewidth=1.4, label="Real-Time Packet SLA Gate (p99 ≤ 25.0 µs)")
    for b, val in zip(bars, lat_vals):
        ax1.text(
            b.get_x() + b.get_width() / 2.0,
            val * 1.15,
            f"{val:.3f} µs" if val < 1.0 else f"{val:.1f} µs",
            ha="center",
            va="bottom",
            fontsize=8.0,
            fontweight="bold" if val < 1.0 else "normal",
            color="#0f172a",
        )
    ax1.set_xticks(bx)
    ax1.set_xticklabels(lat_labels, fontsize=8.4)
    ax1.set_ylabel("Per-Packet Tail Latency p99 (µs, log scale)", fontsize=9.6, fontweight="bold")
    ax1.set_title("A. Tail Latency Across Architectures (71.6× Below SLA)", fontsize=11, fontweight="bold")
    ax1.grid(True, axis="y", which="both", linestyle="--", alpha=0.35)
    ax1.legend(loc="upper left", fontsize=8.3, framealpha=0.92)

    # Panel B: 4-Round Independent Read-Only Law 4 -> Law 5c Adversarial Progression
    r1 = json.loads((REDTEAM / "h8_wargame_report.json").read_text(encoding="utf-8"))["summary"]
    r2 = json.loads((REDTEAM / "h9_law5_report.json").read_text(encoding="utf-8"))["summary"]
    r3 = json.loads((REDTEAM / "h10_law5b_report.json").read_text(encoding="utf-8"))["summary"]
    r4 = json.loads((REDTEAM / "h11_law5c_report.json").read_text(encoding="utf-8"))["summary"]

    rounds = [
        "Round 1 (Law 4)\nH8 / 718a2f4\n20 unseen -> REJECT\n(RC-01..14)",
        "Round 2 (Law 5)\nH9 / e46bae7\n12 unseen -> REJECT\n(R1 20/20, RC-15..24)",
        "Round 3 (Law 5b)\nH10 / 1527282\n12 unseen -> REVISE\n(L5 12/12, RC-25..27)",
        "Round 4 (Law 5c)\nH11 / 771fead\n8 unseen -> ACCEPT\n(L5b 12/12, 0 open)",
    ]
    off_recall = [
        float(r1["unseen_offensive_recall_pct"]),
        float(r2["unseen_offensive_recall_pct"]),
        float(r3["unseen_offensive_recall_pct"]),
        float(r4["unseen_offensive_recall_pct"]),
    ]
    benign_clean = [
        100.0 - float(r1["unseen_benign_fpr_pct"]),
        100.0 - float(r2["unseen_benign_fpr_pct"]),
        100.0 - float(r3["unseen_benign_fpr_pct"]),
        100.0 - float(r4["unseen_benign_fpr_pct"]),
    ]
    # Live C wall_xdp.bpf.c attack-block rate per round (R1: 0/8, R2: 0/7, R3: 5/5, R4: 2/2)
    xdp_block = [0.0, 0.0, 100.0, 100.0]

    rx = np.arange(len(rounds))
    rw = 0.25
    b1 = ax2.bar(rx - rw, off_recall, rw, label="Unseen Offensive Recall (%)", color="#2563eb", edgecolor="#0f172a", linewidth=0.6)
    b2 = ax2.bar(rx, benign_clean, rw, label="Unseen Benign-Twin Clean (100−FPR %)", color="#16a34a", edgecolor="#0f172a", linewidth=0.6)
    b3 = ax2.bar(rx + rw, xdp_block, rw, label="Live C wall_xdp.bpf.c Evasions Blocked (%)", color="#9333ea", edgecolor="#0f172a", linewidth=0.6)
    for group in (b1, b2, b3):
        for bar in group:
            h = bar.get_height()
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                h + 1.8,
                f"{h:.0f}%",
                ha="center",
                va="bottom",
                fontsize=7.7,
                fontweight="bold" if h == 100.0 else "normal",
                color="#0f172a",
            )
    ax2.set_xticks(rx)
    ax2.set_xticklabels(rounds, fontsize=7.9)
    ax2.set_ylim(0, 118)
    ax2.set_ylabel("Independent Unseen Audit Score (%)", fontsize=9.6, fontweight="bold")
    ax2.set_title("B. 4-Round Independent Read-Only Red-Team Convergence (52 Probes)", fontsize=11, fontweight="bold")
    ax2.grid(True, axis="y", linestyle="--", alpha=0.35)
    ax2.legend(loc="upper left", fontsize=8.0, framealpha=0.92)

    fig.suptitle(
        "HearthWall v2: Sub-Microsecond Release Latency & Four-Round Law 4 / Law 5 Adversarial Hardening",
        fontsize=12.4,
        fontweight="bold",
        y=0.985,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    out2 = FIGS / "s6_redteam_and_latency.png"
    fig.savefig(out2, dpi=170)
    plt.close(fig)

    print(f"Generated {out1} and {out2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
