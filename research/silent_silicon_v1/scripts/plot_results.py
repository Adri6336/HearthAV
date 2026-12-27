#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate 300 DPI publication figures for Session 10 (Silent Silicon v1 — Phase 2)."""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/mpl")

import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
REDTEAM = ROOT / "redteam"
FIG_DIR = REPORTS / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def plot_pareto_and_ablation() -> Path:
    models = [
        ("M0\nBaseline", _load(REPORTS / "s10_c0_m0_baseline.json")),
        ("M1\nHard-Lock", _load(REPORTS / "s10_c1_m1_hardlock.json")),
        ("M2\nPolling/DPI", _load(REPORTS / "s10_c1_m2_polling.json")),
        ("M3\nSoft-Trust", _load(REPORTS / "s10_c1_m3_softtrust.json")),
        ("M4\n2A+2B", _load(REPORTS / "s10_c2_m4_2ab.json")),
        ("M5\n2A-2D", _load(REPORTS / "s10_c3_m5_2abcd.json")),
        ("M6★+NoSB\nH17★", _load(REPORTS / "s10_c7_h16_hardened.json")),
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.5, 6.2), dpi=300)
    fig.patch.set_facecolor("#FAFAFC")

    # Panel A: Pareto Frontier (Steady Energy J/hr [log] vs Overall Protection %, colored by BTFR)
    xs = [max(m[1]["summary"]["steady_energy_j_hr"], 0.01) for m in models]
    ys = [m[1]["summary"]["overall_ss_score_pct"] for m in models]
    btfrs = [m[1]["summary"]["benign_workflow_fpr_pct"] for m in models]
    colors = [
        "#6B7280",  # M0
        "#DC2626",  # M1 (45% BTFR)
        "#EA580C",  # M2 (16.84 J/hr)
        "#D97706",  # M3
        "#2563EB",  # M4
        "#0891B2",  # M5
        "#059669",  # M6★
    ]
    markers = ["o", "X", "s", "D", "^", "P", "*"]
    sizes = [110, 145, 130, 120, 130, 145, 310]

    ax1.set_xscale("log")
    ax1.axvspan(0.01, 0.40, color="#ECFDF5", alpha=0.65, zorder=0, label="Battery Budget (≤ 0.40 J/hr)")
    ax1.axvline(0.40, color="#059669", linestyle="--", linewidth=1.3, zorder=1)
    ax1.axhline(99.0, color="#059669", linestyle=":", linewidth=1.1, zorder=1)

    offsets = [
        (10, 6),    # M0
        (10, -16),  # M1
        (-98, 10),  # M2
        (10, 6),    # M3
        (10, 8),    # M4
        (-74, -22), # M5
        (12, -16),  # M6★
    ]
    for (lbl, data), x, y, btfr, col, mk, sz, (dx, dy) in zip(
        models, xs, ys, btfrs, colors, markers, sizes, offsets
    ):
        ax1.scatter([x], [y], c=col, marker=mk, s=sz, edgecolors="#111827", linewidths=0.9, zorder=4)
        short = lbl.replace("\n", " ")
        wakes = data["summary"]["idle_wakes_per_hr"]
        tag = f"{short}\n{y:.1f}% | {x:.3f} J/hr"
        if btfr > 0:
            tag += f"\nBTFR={btfr:.0f}%"
        elif wakes > 0:
            tag += f"\n{wakes:,} wakes/hr"
        elif "M6" in short:
            tag += "\n0% BTFR | 0 wakes/hr"
        ax1.annotate(
            tag,
            (x, y),
            xytext=(dx, dy),
            textcoords="offset points",
            fontsize=8.0,
            fontweight="bold" if "M6" in short else "normal",
            color="#064E3B" if "M6" in short else "#1F2937",
            bbox=dict(boxstyle="round,pad=0.25", fc="white", ec=col, alpha=0.92, lw=0.9),
            zorder=5,
        )

    ax1.set_xlim(0.012, 32.0)
    ax1.set_ylim(0, 112)
    ax1.set_xlabel("Incremental Laptop Steady Energy (J/hr, log scale; lower is better)", fontsize=10, fontweight="bold")
    ax1.set_ylabel("Overall Phase 2 Protection Score (%)", fontsize=10, fontweight="bold")
    ax1.set_title("(a) Silent Silicon v1 Pareto Frontier: Protection vs. Battery & UX", fontsize=11.5, fontweight="bold", pad=10)
    ax1.grid(True, which="both", linestyle=":", alpha=0.45)
    ax1.legend(loc="lower right", fontsize=8.5, frameon=True)

    # Panel B: Grouped KPI Ablation (M0, M1, M2, M3, M4, M6★)
    sel = [
        ("M0 Base", models[0][1], "#9CA3AF"),
        ("M1 Lock", models[1][1], "#EF4444"),
        ("M2 Poll", models[2][1], "#F97316"),
        ("M3 Soft", models[3][1], "#F59E0B"),
        ("M4 2A+2B", models[4][1], "#3B82F6"),
        ("M6★+NoSB", models[6][1], "#10B981"),
    ]
    kpi_labels = ["STTR\n(2A)", "SZPR\n(2B)", "PTAG\n(2C)", "ACTD\n(2D)", "SILO\nCompat", "BEEP\nBattery", "100-BTFR\nZero-Fric"]
    kpi_keys = [
        "silicon_tpm_trust_pct",
        "surgical_zones_persistence_pct",
        "physical_touch_authority_pct",
        "agentic_c2_detection_pct",
        "silent_degradation_compat_pct",
        "battery_energy_efficiency_pct",
        "benign_workflow_fpr_pct",
    ]

    x_idx = np.arange(len(kpi_labels))
    width = 0.13
    for i, (mlbl, mdata, col) in enumerate(sel):
        s = mdata["summary"]
        vals = [
            (100.0 - s[k]) if k == "benign_workflow_fpr_pct" else s[k]
            for k in kpi_keys
        ]
        offset = (i - (len(sel) - 1) / 2.0) * width
        ax2.bar(x_idx + offset, vals, width, label=mlbl, color=col, edgecolor="#1F2937", linewidth=0.5, zorder=3)

    ax2.axhline(99.0, color="#059669", linestyle="--", linewidth=1.0, alpha=0.8, zorder=2)
    ax2.set_xticks(x_idx)
    ax2.set_xticklabels(kpi_labels, fontsize=8.8, fontweight="bold")
    ax2.set_ylim(0, 112)
    ax2.set_ylabel("Score (%)", fontsize=10, fontweight="bold")
    ax2.set_title("(b) Controlled 7-KPI Ablation Across Phase 2 Architectures", fontsize=11.5, fontweight="bold", pad=10)
    ax2.grid(axis="y", linestyle=":", alpha=0.5, zorder=0)
    ax2.legend(loc="upper left", ncol=3, fontsize=8.0, frameon=True)

    fig.suptitle(
        "HearthAV Silent Silicon v1 (Session 10 · Phase 2) — Air-Gapped Linux 6.8 KVM & Offline Rust/eBPF Ablation",
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    out = FIG_DIR / "s10_pareto_and_ablation.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_workstreams_and_audit() -> Path:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.5, 6.0), dpi=300)
    fig.patch.set_facecolor("#FAFAFC")

    # Panel A: 6-Round Independent Read-Only Red-Team Convergence (Core Law 4/5/5b + No-SB H13/H15/H17)
    rounds = [
        "R1 · Law 4\n(H7/M5)\n40 Probes",
        "R2 · Law 5\n(H9/H8)\n30 Probes",
        "R3 · Law 5b\n(H11/H10)\n18 Probes",
        "R4 · No-SB\n(H13/C7)\n22 Probes",
        "R5 · No-SB\n(H15/H14)\n20 Probes",
        "R6 · No-SB\n(H17/H16)\n16 Probes",
    ]
    crit = np.array([3, 0, 0, 0, 0, 0])
    high = np.array([9, 3, 0, 4, 0, 0])
    med = np.array([3, 1, 0, 4, 3, 0])
    benign_fp = np.array([0, 0, 0, 0, 0, 0])

    x = np.arange(len(rounds))
    w = 0.56
    ax1.bar(x, crit, w, label="CRITICAL", color="#991B1B", edgecolor="#111827", linewidth=0.7, zorder=3)
    ax1.bar(x, high, w, bottom=crit, label="HIGH", color="#DC2626", edgecolor="#111827", linewidth=0.7, zorder=3)
    ax1.bar(x, med, w, bottom=crit + high, label="MEDIUM", color="#F59E0B", edgecolor="#111827", linewidth=0.7, zorder=3)
    ax1.axvline(2.5, color="#475569", linestyle="--", linewidth=1.1, alpha=0.8, zorder=2)
    ax1.text(1.0, 19.3, "Core Phase 2 (2A–2D)", ha="center", va="top", fontsize=8.3, fontweight="bold", color="#334155")
    ax1.text(4.0, 19.3, "No-Secure-Boot TPM 2.0 (ProfileC)", ha="center", va="top", fontsize=8.3, fontweight="bold", color="#0F766E")

    totals = crit + high + med
    verdicts = [
        "REJECT\n15 RCs",
        "REJECT\n+4 RCs",
        "ACCEPT\n19/19",
        "REJECT\n+8 RCs",
        "REJECT\n+3 RCs",
        "ACCEPT ★\n30/30",
    ]
    for i, (tot, vtxt, fp) in enumerate(zip(totals, verdicts, benign_fp)):
        ax1.text(
            i,
            tot + 0.45,
            f"{vtxt}\nFP: {fp}%",
            ha="center",
            va="bottom",
            fontsize=7.6,
            fontweight="bold",
            color="#065F46" if tot == 0 else "#7F1D1D",
            bbox=dict(boxstyle="round,pad=0.22", fc="#ECFDF5" if tot == 0 else "#FEF2F2", ec="#059669" if tot == 0 else "#DC2626", lw=0.85),
        )

    ax1.set_xticks(x)
    ax1.set_xticklabels(rounds, fontsize=7.9, fontweight="bold")
    ax1.set_ylim(0, 20.8)
    ax1.set_ylabel("Confirmed New Root Causes (Count)", fontsize=10, fontweight="bold")
    ax1.set_title("(a) 6-Round Independent Red-Team Convergence (0 SHA-256 Overlap, 418 Total Items)", fontsize=10.4, fontweight="bold", pad=10)
    ax1.grid(axis="y", linestyle=":", alpha=0.5, zorder=0)
    ax1.legend(loc="upper right", bbox_to_anchor=(0.99, 0.88), fontsize=8.2, frameon=True)

    # Panel B: Resource & Latency Budget Utilization (% of Strict Ceiling — Lower is Better)
    metrics = [
        ("Turn-Taking Hot-Path p99", 0.014, 0.050, "ms"),
        ("FIDO2/SSHSIG Verify p99", 0.361, 2.000, "ms"),
        ("Zone Landlock Launch", 5.40, 15.00, "ms"),
        ("RawFS Header Parse", 1.80, 5.00, "ms"),
        ("Steady Energy Budget", 0.115, 0.400, "J/hr"),
        ("Turn-Taking L2 RAM", 64.0, 80.0, "KiB"),
        ("HearthMesh Fixed RAM", 448.0, 512.0, "KiB"),
        ("EntityState RAM Delta", 0.0, 64.0, "B (0 B Δ)"),
    ]
    labels_b = [m[0] for m in metrics]
    pct_used = [100.0 * m[1] / m[2] for m in metrics]
    y_pos = np.arange(len(metrics))
    bar_cols = ["#059669" if p <= 50 else "#0284C7" if p <= 85 else "#2563EB" for p in pct_used]

    ax2.barh(y_pos, pct_used, height=0.58, color=bar_cols, edgecolor="#111827", linewidth=0.6, zorder=3)
    ax2.axvline(100.0, color="#DC2626", linestyle="--", linewidth=1.3, label="Hard Ceiling (100%)", zorder=4)
    for i, (name, val, cap, unit) in enumerate(metrics):
        pct = pct_used[i]
        txt = f"0 B Δ (0.0%)" if "0 B" in unit else f"{val:g} / {cap:g} {unit} ({pct:.1f}%)"
        ax2.text(min(pct + 2.0, 102.0), i, txt, va="center", ha="left", fontsize=8.3, fontweight="bold", color="#111827")

    ax2.set_yticks(y_pos)
    ax2.set_yticklabels(labels_b, fontsize=8.8, fontweight="bold")
    ax2.invert_yaxis()
    ax2.set_xlim(0, 138)
    ax2.set_xlabel("Share of Strict Phase 2 Budget Consumed (%; ≤ 100% PASS)", fontsize=10, fontweight="bold")
    ax2.set_title("(b) Phase 2 M6★+NoSB Measured Latency, RAM & Battery Footprint vs. Ceilings", fontsize=10.4, fontweight="bold", pad=10)
    ax2.grid(axis="x", linestyle=":", alpha=0.5, zorder=0)
    ax2.legend(loc="lower right", fontsize=8.5, frameon=True)

    fig.suptitle(
        "HearthAV Silent Silicon v1 (Session 10 · Phase 2) — Adversarial Convergence & Resource Efficiency",
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    out = FIG_DIR / "s10_workstreams_and_audit.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def main() -> int:
    p1 = plot_pareto_and_ablation()
    p2 = plot_workstreams_and_audit()
    print(f"Generated 300 DPI figures:\n  {p1}\n  {p2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
