#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate publication-quality Session 8 (HearthSetup v1) figures at 300 DPI.

Produces two 2-panel figures under ``research/hearthsetup_v1/reports/figures/``:
1. ``s8_pareto_and_ablation.png`` — Security–Energy Pareto Frontier & 8-Metric Breakdown (M0..M6).
2. ``s8_escalation_and_audit.png`` — Progressive P0->P5 Ratchet Profile & 9-Round Red-Team Convergence.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib-hearthsetup")

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
REDTEAM = ROOT / "redteam"
FIGS = REPORTS / "figures"


def _load_round_stats() -> list[dict[str, object]]:
    """Read immutable Round 1..Round 9 Red-Team JSON summaries directly from disk."""
    specs = [
        ("R1\nLaw 4\n(H8)", "rt_law4_report.json", 6, 16),
        ("R2\nLaw 5\n(H9)", "rt_law5_report.json", 5, 19),
        ("R3\nLaw 5b\n(H10)", "rt_law5b_report.json", 1, 8),
        ("R4\nLaw 5c\n(H11)", "rt_law5c_report.json", 1, 7),
        ("R5\nLaw 5d\n(H12)", "rt_law5d_report.json", 0, 4),
        ("R6\nLaw 5e\n(H13)", "rt_law5e_report.json", 0, 3),
        ("R7\nLaw 5f\n(H14)", "rt_law5f_report.json", 0, 2),
        ("R8\nLaw 5g\n(H15)", "rt_law5g_report.json", 0, 3),
        ("R9\nLaw 5h\n(H16★)", "rt_law5h_report.json", 0, 0),
    ]
    rows: list[dict[str, object]] = []
    for label, fname, crit, new_rcs in specs:
        data = json.loads((REDTEAM / fname).read_text(encoding="utf-8"))
        summary = data.get("summary", data)
        total = int(summary["total_probes"])
        held = int(summary["defenses_held"])
        broken = int(summary["defenses_broken"])
        rows.append(
            {
                "label": label,
                "total": total,
                "held": held,
                "broken": broken,
                "held_pct": 100.0 * held / max(total, 1),
                "broken_pct": 100.0 * broken / max(total, 1),
                "crit": crit,
                "new_rcs": new_rcs,
            }
        )
    return rows


def build_pareto_and_ablation(ablation: dict[str, dict], m6: dict) -> Path:
    """Render Figure 1: Update/Steady Energy Pareto & 8-Metric Ablation Breakdown."""
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.edgecolor": "#334155",
            "axes.linewidth": 0.9,
        }
    )

    m0 = ablation["M0"]["summary"]
    m1 = ablation["M1"]["summary"]
    m2 = ablation["M2"]["summary"]
    m3 = ablation["M3"]["summary"]
    m4 = ablation["M4"]["summary"]
    m5 = ablation["M5"]["summary"]
    m5b = ablation["M5b"]["summary"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16.4, 6.6), dpi=300)
    fig.patch.set_facecolor("#ffffff")

    # Panel A: Security–Energy Pareto Frontier (Steady-State Self-Protection J/hr vs Overall Score)
    # Using steady-state self-protection energy on log x-axis cleanly separates all 8 points!
    entries = [
        ("M0 Baseline\n(H1 ACCEPTED)", m0, "#64748b", "o", False),
        ("M1 Naive chattr+i\n+ 10s Sweep (H2 REJ)", m1, "#dc2626", "X", False),
        ("M2 Clean Rebuild\n+ 10Hz Poll (H3 REJ)", m2, "#ea580c", "X", False),
        ("M3 Best-Effort\nrm -rf (H4 REJ)", m3, "#b91c1c", "X", False),
        ("M4 P0–P5 Ratchet\n(H5 REVISED)", m4, "#2563eb", "s", False),
        ("M5 +Adaptive TUI\n& Distros (H6 REV)", m5, "#7c3aed", "D", False),
        ("M5b +Cache & 0Hz\nProto (H7 REV)", m5b, "#0891b2", "^", False),
        ("M6 HearthSetup v1\nPROD (H16★ ACCEPT)", m6, "#15803d", "*", True),
    ]

    # Carefully placed non-overlapping annotation anchors (x_text, y_text, ha)
    pos_map = {
        "M0": (4.0, 62.0, "right"),
        "M1": (330.0, 69.5, "right"),
        "M2": (135.0, 42.5, "center"),
        "M3": (4.8, 43.0, "right"),
        "M4": (0.14, 75.5, "left"),
        "M5 ": (0.14, 89.2, "left"),
        "M5b": (0.28, 99.6, "left"),
        "M6": (0.045, 108.8, "left"),
    }

    for lbl, s, col, mk, is_prod in entries:
        x_j = float(s["steady_selfprotect_j_hr"])
        y_sc = float(s["overall_setup_score_pct"])
        upd_j = float(s["update_total_j"])
        # Slight horizontal jitter only between identical steady-state M5b/M6 markers for legibility
        x_plot = x_j * (0.86 if is_prod else (1.16 if lbl.startswith("M5b") else 1.0))
        ax1.scatter(
            [x_plot],
            [y_sc],
            s=420 if is_prod else 155,
            c=col,
            marker=mk,
            edgecolors="#0f172a",
            linewidths=1.25 if is_prod else 0.95,
            zorder=7 if is_prod else 5,
        )
        tx, ty, ha = (x_plot * 1.4, y_sc + 2.0, "left")
        for pref, coords in pos_map.items():
            if lbl.startswith(pref):
                tx, ty, ha = coords
                break
        sub = f"steady {x_j:.4f} J/hr | upd {upd_j:,.1f} J" if x_j < 1.0 else f"steady {x_j:.1f} J/hr | upd {upd_j:,.0f} J"
        ax1.annotate(
            f"{lbl.replace(chr(10), ' ')}\n({y_sc:.2f}% · {sub})",
            (x_plot, y_sc),
            xytext=(tx, ty),
            ha=ha,
            va="center",
            fontsize=7.3,
            fontweight="bold" if is_prod else "normal",
            color="#0f172a",
            bbox={
                "boxstyle": "round,pad=0.25",
                "fc": "#f0fdf4" if is_prod else "#ffffff",
                "ec": "#15803d" if is_prod else ("#dc2626" if "REJ" in lbl else "#cbd5e1"),
                "alpha": 0.94,
                "lw": 1.2 if is_prod else 0.7,
            },
            arrowprops={"arrowstyle": "->", "color": "#475569", "lw": 0.85, "shrinkA": 2, "shrinkB": 5},
            zorder=8 if is_prod else 6,
        )

    ax1.set_xscale("log")
    ax1.set_xlim(0.009, 1000.0)
    ax1.set_ylim(36.0, 115.5)
    ax1.axvline(
        float(m1["steady_selfprotect_j_hr"]),
        color="#dc2626",
        linestyle=":",
        linewidth=1.35,
        label=f"M1 Naive 10s Sweep: 523.2 J/hr (27,024× higher than M6)",
    )
    ax1.axvline(
        float(m0["steady_selfprotect_j_hr"]),
        color="#64748b",
        linestyle="--",
        linewidth=1.25,
        label=f"M0 Baseline: 14.63 J/hr (755.8× higher) · Upd 8,117 J (742.3×)",
    )
    ax1.axvspan(0.009, 0.05, color="#dcfce7", alpha=0.38, zorder=1, label="Target Battery Gate (≤ 0.05 J/hr, 0 idle wakes/hr)")
    ax1.set_xlabel("1-Hour Steady-State Self-Protection Energy (Joules / hr, log scale)", fontsize=9.4, fontweight="bold")
    ax1.set_ylabel("8-Metric Composite Lifecycle Score (%)", fontsize=9.6, fontweight="bold")
    ax1.set_title("A. Security–Energy Pareto Frontier (Air-Gapped Linux 6.8 KVM)", fontsize=11.0, fontweight="bold", pad=10)
    ax1.grid(True, which="both", linestyle="--", alpha=0.30)
    ax1.legend(loc="upper right", fontsize=7.5, framealpha=0.96)

    # Panel B: Eight-Metric Breakdown
    metric_keys = [
        ("STPR\nSelf-Prot", "self_protection_escalation_pct", False),
        ("TXSR\nCrash/Purge", "transactional_lifecycle_safety_pct", False),
        ("TUAX\nTerm UX", "terminal_ux_compat_pct", False),
        ("OSDC\nDistros", "os_distro_compat_pct", False),
        ("BEEP\nBattery", "battery_energy_efficiency_pct", False),
        ("100−BTFR\nNon-Disrupt", "benign_workflow_fpr_pct", True),
        ("FRLA\nFuzz/p99", "fuzz_latency_resilience_pct", False),
        ("Overall\nComposite", "overall_setup_score_pct", False),
    ]
    x = np.arange(len(metric_keys))
    w = 0.162
    compare = [
        ("M0 Baseline", m0, "#64748b", ""),
        ("M1 Hard-Lock [REJ]", m1, "#dc2626", "//"),
        ("M4 P0–P5 Ratchet", m4, "#2563eb", ""),
        ("M5 +TUI & Distros", m5, "#7c3aed", ""),
        ("M6 HearthSetup v1 (H16★)", m6, "#15803d", ""),
    ]
    for idx, (clbl, s, col, hatch) in enumerate(compare):
        vals = [(100.0 - float(s[k])) if inv else float(s[k]) for _, k, inv in metric_keys]
        bars = ax2.bar(
            x + (idx - 2.0) * w,
            vals,
            w,
            label=clbl,
            color=col,
            hatch=hatch,
            edgecolor="#0f172a",
            linewidth=0.55,
            alpha=0.93,
        )
        if idx == 4:
            for b, v in zip(bars, vals):
                ax2.text(
                    b.get_x() + b.get_width() / 2.0,
                    v + 1.5,
                    f"{v:.0f}%",
                    ha="center",
                    va="bottom",
                    fontsize=7.2,
                    fontweight="bold",
                    color="#14532d",
                )

    ax2.set_xticks(x)
    ax2.set_xticklabels([m[0] for m in metric_keys], fontsize=8.2)
    ax2.set_ylim(0, 121.0)
    ax2.set_ylabel("Score (%)", fontsize=9.6, fontweight="bold")
    ax2.set_title("B. Eight-Metric Progressive Ablation (M0 → M6 H16★)", fontsize=11.0, fontweight="bold", pad=10)
    ax2.grid(True, axis="y", linestyle="--", alpha=0.32)
    ax2.legend(loc="upper center", ncol=3, fontsize=7.6, framealpha=0.95)

    fig.suptitle(
        "HearthSetup v1 (Session 8): Controlled KVM Ablation — 742.3× Update Energy & 27,024× Steady-State Battery Reduction at 100.00% Security",
        fontsize=12.2,
        fontweight="bold",
        y=0.985,
        color="#0f172a",
    )
    plt.tight_layout(rect=[0, 0, 1, 0.945])
    out = FIGS / "s8_pareto_and_ablation.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def build_escalation_and_audit(rounds: list[dict[str, object]]) -> Path:
    """Render Figure 2: P0->P5 Progressive Escalation & 9-Round Red-Team Convergence."""
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.edgecolor": "#334155",
            "axes.linewidth": 0.9,
        }
    )

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16.4, 6.6), dpi=300)
    fig.patch.set_facecolor("#ffffff")

    # Panel A: Progressive Monotonic P0 -> P5 Self-Protection Ratchet
    tiers = [
        "P0\nBootstrap\nQuarantine",
        "P1\nRoot Seal &\nReceipts",
        "P2\nUser Runtime\n& Landlock",
        "P3\nGuarded BPF\nLSM (512)",
        "P4\nHearthMesh\nIntegrity",
        "P5\nOffline Boot\nRescue",
    ]
    # Cumulative coverage across the 16 AI-APT lifecycle attack vectors (STPR)
    cum_vectors = [3, 7, 10, 14, 15, 16]
    cum_pct = [100.0 * v / 16.0 for v in cum_vectors]
    tier_colors = ["#94a3b8", "#38bdf8", "#3b82f6", "#6366f1", "#10b981", "#15803d"]
    tier_caps = [
        "bash -p re-exec\nPATH/env strip\nO_NOFOLLOW lock",
        "0600 root seal\nPillai fsync\nboot_id lease",
        "User manifest\nDual-gate purge\n0 Hz SIGWINCH",
        "18 LSM hooks\n512 disk slots\nSibling PIDs",
        "Plane::Integrity\nR5 learner\nfreeze",
        "Signed ESP\nLive Rescue\ncross-view",
    ]

    x_t = np.arange(len(tiers))
    bars = ax1.bar(x_t, cum_pct, width=0.58, color=tier_colors, edgecolor="#0f172a", linewidth=0.9, zorder=4)
    ax1.plot(x_t, cum_pct, color="#0f172a", marker="o", markersize=6.5, linewidth=1.8, zorder=5, label="Cumulative AI-APT Vector Coverage (%)")

    for xi, (b, v, pct, cap) in enumerate(zip(bars, cum_vectors, cum_pct, tier_caps)):
        ax1.text(
            xi - (0.08 if xi <= 2 else 0.0),
            pct + 3.0,
            f"{v}/16 ({pct:.1f}%)",
            ha="center",
            va="bottom",
            fontsize=8.1,
            fontweight="bold",
            color="#0f172a",
            bbox={"boxstyle": "round,pad=0.14", "fc": "#ffffff", "ec": "none", "alpha": 0.85},
            zorder=7,
        )
        y_box = 9.0 if xi == 0 else max(pct * 0.48, 20.0)
        ax1.text(
            xi,
            y_box,
            cap,
            ha="center",
            va="center",
            fontsize=6.7,
            color="#ffffff" if xi >= 2 else "#0f172a",
            fontweight="bold",
            bbox={
                "boxstyle": "round,pad=0.22",
                "fc": "#0f172a" if xi >= 2 else "#f8fafc",
                "ec": "none",
                "alpha": 0.42 if xi >= 2 else 0.88,
            },
            zorder=6,
        )

    ax1.axhline(12.5, color="#dc2626", linestyle="--", linewidth=1.35, label="M0 Baseline STPR (2/16 = 12.5%)")
    ax1.text(
        0.03,
        0.79,
        "Monotonic 3-Axis Partial Order:\n"
        "  (wall, gate, kernel) never downgrades\n"
        "  without boot_id-bound HMAC lease\n"
        "Steady-State Energy across P1–P5:\n"
        "  0.01936 J/hr · 0 idle wakes/hr\n"
        "  (vs 523.2 J/hr naive 10s sweep)",
        transform=ax1.transAxes,
        fontsize=7.8,
        va="top",
        ha="left",
        bbox={"boxstyle": "round,pad=0.4", "fc": "#f0fdf4", "ec": "#15803d", "lw": 1.0, "alpha": 0.96},
        zorder=8,
    )
    ax1.set_xticks(x_t)
    ax1.set_xticklabels(tiers, fontsize=8.0, fontweight="bold")
    ax1.set_ylim(0, 118.0)
    ax1.set_ylabel("Cumulative AI-APT Lifecycle Tamper Coverage (%)", fontsize=9.4, fontweight="bold")
    ax1.set_title("A. Progressive Monotonic P0 → P5 Self-Protection Ratchet", fontsize=11.0, fontweight="bold", pad=10)
    ax1.grid(True, axis="y", linestyle="--", alpha=0.32)
    ax1.legend(loc="upper left", bbox_to_anchor=(0.01, 0.99), fontsize=7.9, framealpha=0.95)

    # Panel B: 9-Round Independent Read-Only Red-Team Convergence
    xr = np.arange(len(rounds))
    held_vals = [int(r["held"]) for r in rounds]
    broken_vals = [int(r["broken"]) for r in rounds]
    held_pct = [float(r["held_pct"]) for r in rounds]
    broken_pct = [float(r["broken_pct"]) for r in rounds]
    crit_vals = [int(r["crit"]) for r in rounds]
    rc_vals = [int(r["new_rcs"]) for r in rounds]

    ax2.bar(
        xr,
        held_pct,
        width=0.58,
        color="#16a34a",
        edgecolor="#0f172a",
        linewidth=0.75,
        label="Unseen Probes HELD (%)",
        zorder=3,
    )
    ax2.bar(
        xr,
        broken_pct,
        bottom=held_pct,
        width=0.58,
        color="#ef4444",
        edgecolor="#0f172a",
        linewidth=0.75,
        alpha=0.88,
        label="Unseen Probes BROKEN (%)",
        zorder=3,
    )

    for xi, (h, b, hp, rc) in enumerate(zip(held_vals, broken_vals, held_pct, rc_vals)):
        tot = h + b
        ax2.text(
            xi,
            102.0,
            f"{h}/{tot}\n({rc} RC)" if rc > 0 else f"{h}/{tot}\nACCEPT",
            ha="center",
            va="bottom",
            fontsize=7.3,
            fontweight="bold",
            color="#15803d" if b == 0 else "#991b1b",
        )

    ax2_r = ax2.twinx()
    ax2_r.plot(
        xr,
        crit_vals,
        color="#7f1d1d",
        marker="D",
        markersize=6.2,
        linewidth=2.0,
        linestyle="-",
        label="CRITICAL RCs Discovered",
        zorder=6,
    )
    ax2_r.plot(
        xr,
        rc_vals,
        color="#1e3a8a",
        marker="s",
        markersize=5.2,
        linewidth=1.55,
        linestyle="--",
        label="Total New RCs / Round",
        zorder=5,
    )
    ax2_r.set_ylabel("New Root Causes / Round (count)", fontsize=9.3, fontweight="bold", color="#1e3a8a")
    ax2_r.set_ylim(-1.0, 27.0)
    ax2_r.tick_params(axis="y", labelcolor="#1e3a8a")

    ax2.set_xticks(xr)
    ax2.set_xticklabels([str(r["label"]) for r in rounds], fontsize=7.6, fontweight="bold")
    ax2.set_ylim(0, 130.0)
    ax2.set_ylabel("Disjoint Adversarial Probe Outcome (%)", fontsize=9.4, fontweight="bold")
    ax2.set_title("B. 9-Round Independent Read-Only Red-Team Audit (204 Probes, 0 Overlap)", fontsize=10.8, fontweight="bold", pad=10)
    ax2.grid(True, axis="y", linestyle="--", alpha=0.30)

    # Combine legends cleanly along the top whitespace
    h1, l1 = ax2.get_legend_handles_labels()
    h2, l2 = ax2_r.get_legend_handles_labels()
    ax2.legend(h1 + h2, l1 + l2, loc="upper center", bbox_to_anchor=(0.50, 0.995), ncol=2, fontsize=7.5, framealpha=0.96)

    ax2.annotate(
        "UNCONDITIONAL ACCEPT\n20/20 HELD · 0 BROKEN\n62/62 RCs Closed\n538 Disjoint Items",
        xy=(8, 100.0),
        xytext=(5.4, 59.0),
        ha="center",
        va="center",
        fontsize=7.7,
        fontweight="bold",
        color="#14532d",
        bbox={"boxstyle": "round,pad=0.35", "fc": "#f0fdf4", "ec": "#15803d", "lw": 1.25},
        arrowprops={"arrowstyle": "->", "color": "#15803d", "lw": 1.3},
        zorder=9,
    )

    fig.suptitle(
        "HearthSetup v1 (Session 8): Monotonic Self-Protection Escalation & Adversarial Convergence Across 9 Independent KVM Audit Rounds",
        fontsize=12.0,
        fontweight="bold",
        y=0.985,
        color="#0f172a",
    )
    plt.tight_layout(rect=[0, 0, 1, 0.945])
    out = FIGS / "s8_escalation_and_audit.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def main() -> int:
    FIGS.mkdir(parents=True, exist_ok=True)
    ablation = json.loads((REPORTS / "s8_c0_c2_ablation.json").read_text(encoding="utf-8"))["models"]
    m6_raw = json.loads((REPORTS / "s8_c11_h16_m6.json").read_text(encoding="utf-8"))
    m6 = m6_raw["models"]["M6"]["summary"] if "models" in m6_raw else m6_raw["summary"]
    rounds = _load_round_stats()

    p1 = build_pareto_and_ablation(ablation, m6)
    p2 = build_escalation_and_audit(rounds)
    print(f"Generated {p1} ({p1.stat().st_size:,} bytes)")
    print(f"Generated {p2} ({p2.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
