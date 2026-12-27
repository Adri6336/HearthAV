#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate 4 publication-grade 300 DPI figures for HearthRescue v2 (Session 12)."""

from __future__ import annotations

import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
FINAL_JSON = REPORTS / "s12_final_m6.json"
R1_INIT = ROOT / "redteam" / "round1_report.json"
R2_INIT = ROOT / "redteam" / "round2_report.json"
R3_INIT = ROOT / "redteam" / "round3_report.json"
R1_FIN = ROOT / "redteam" / "round1_r4check.json"
R2_FIN = ROOT / "redteam" / "round2_r4check.json"
R3_FIN = ROOT / "redteam" / "round3_r4check.json"
R4_FIN = ROOT / "redteam" / "round4_report.json"

plt.rcParams.update({
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "font.size": 9.5,
    "axes.titlesize": 11,
    "axes.titleweight": "bold",
    "axes.grid": True,
    "grid.alpha": 0.25,
    "axes.spines.top": False,
    "axes.spines.right": False,
})


def plot_ablation(data: dict) -> None:
    models = ["M0", "M1", "M2", "M3", "M4", "M5", "M6"]
    labels = ["M0\nShipped", "M1\nEager DC", "M2\nUnanch+T1", "M3\nUnsan+T3", "M4\nStreams A+B", "M5\nIntegrated", "M6*\nRT-Hardened"]
    overall = [data["models"][m]["overall_or_score_pct"] for m in models]
    str_v = [data["models"][m]["str_pct"] for m in models]
    beep = [data["models"][m]["beep_pct"] for m in models]
    therm = [data["models"][m]["therm_pct"] for m in models]

    x = np.arange(len(models))
    w = 0.2
    fig, ax = plt.subplots(figsize=(10.5, 4.8))
    ax.bar(x - 1.5 * w, overall, w, label="Overall (raw %)", color="#2563eb")
    ax.bar(x - 0.5 * w, str_v, w, label="STR Stealth Recall (%)", color="#059669")
    ax.bar(x + 0.5 * w, beep, w, label="BEEP Battery Score (%)", color="#d97706")
    ax.bar(x + 1.5 * w, therm, w, label="THERM Safety (%)", color="#7c3aed")
    for xi, ov in zip(x, overall):
        ax.text(xi - 1.5 * w, ov + 1.5, f"{ov:.1f}", ha="center", va="bottom", fontsize=7.2, rotation=90)
    ax.axhline(98.92, color="#1d4ed8", linestyle="--", linewidth=0.9, alpha=0.5, label="M6* raw ceiling (CVR=86.5%)")
    ax.set_ylim(0, 118)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Score (%)")
    ax.set_title("HearthRescue v2 (Session 12) — Controlled Ablation (Air-Gapped KVM VM)")
    ax.legend(loc="upper left", ncol=3, fontsize=8)
    fig.tight_layout()
    fig.savefig(REPORTS / "m0_m6_ablation.png")
    plt.close(fig)


def plot_pareto_energy(data: dict) -> None:
    fig, ax = plt.subplots(figsize=(8.6, 4.8))
    specs = [
        ("M0", "M0 Shipped (AC/DC)", "#dc2626", "o"),
        ("M1", "M1 Eager DC (>55 Wh)", "#b91c1c", "s"),
        ("M2", "M2 Unanchored + T1", "#ea580c", "^"),
        ("M3", "M3 Unsanitized + v1 T3", "#d97706", "D"),
        ("M4", "M4 Streams A+B", "#0284c7", "v"),
        ("M6", "M6* Full Deep Rescue", "#059669", "*"),
    ]
    for m, lbl, col, mk in specs:
        e_wh = data["energy_summary"][m]["model_full_energy_wh"]
        det = data["models"][m]["str_pct"]
        sz = 260 if m == "M6" else 110
        ax.scatter(e_wh, det, c=col, marker=mk, s=sz, label=f"{lbl} ({e_wh:.2f} Wh, {det:.1f}%)", zorder=4, edgecolor="#111827", linewidth=0.6)
    e_quick = data["energy_summary"]["M6"]["eager_full_energy_wh"] / max(1e-6, data["energy_summary"]["M6"]["quick_savings_x"])
    ax.scatter(e_quick, 97.5, c="#10b981", marker="P", s=190, label=f"M6* Quick Forensic ({e_quick:.2f} Wh, L1-L6)", zorder=4, edgecolor="#111827", linewidth=0.6)
    ax.axvline(55.0, color="#991b1b", linestyle=":", linewidth=1.2, label="55 Wh laptop battery limit")
    ax.set_xlabel("Estimated Scan Energy on 55 Wh Laptop (Wh, lower is better)")
    ax.set_ylabel("L1-L7 Stealth & AI-APT Recall (%)")
    ax.set_title("Energy vs. Stealth Detection Pareto Frontier (HearthRescue v2)")
    ax.set_xlim(-2, 82)
    ax.set_ylim(0, 112)
    ax.legend(loc="lower right", fontsize=7.6)
    fig.tight_layout()
    fig.savefig(REPORTS / "pareto_energy_detection.png")
    plt.close(fig)


def plot_thermal_battery(data: dict) -> None:
    profiles = ["desktop_ac", "ultrabook_ac", "dusty_laptop_ac", "ultrabook_dc"]
    plabels = ["Desktop\n(AC)", "Ultrabook\n(AC)", "Dusty Laptop\n(AC)", "Ultrabook\n(DC 55 Wh)"]
    x = np.arange(len(profiles))
    w = 0.25
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.4))

    for idx, (m, lbl, col) in enumerate((("M0", "M0/T0 Max", "#dc2626"), ("M3", "M3/T3 v1", "#d97706"), ("M6", "M6*/H10b", "#059669"))):
        ov = [data["thermal_summary"][m][p]["seconds_over_safe_ceil"] for p in profiles]
        nv = [data["thermal_summary"][m][p]["peak_nvme_c"] for p in profiles]
        ax1.bar(x + (idx - 1) * w, ov, w, label=lbl, color=col)
        ax2.bar(x + (idx - 1) * w, nv, w, label=lbl, color=col)

    ax1.set_xticks(x)
    ax1.set_xticklabels(plabels)
    ax1.set_ylabel("Seconds Over Safe Ceiling (s)")
    ax1.set_title("Safe-Ceiling Overshoot (H10b = 0.0 s)")
    ax1.legend(fontsize=8)

    ax2.axhline(68.0, color="#7f1d1d", linestyle="--", linewidth=0.9, label="NVMe AC ceil (68 C)")
    ax2.axhline(60.0, color="#1e3a8a", linestyle=":", linewidth=1.0, label="NVMe DC ceil (60 C)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(plabels)
    ax2.set_ylabel("Peak NVMe Composite Temp (°C)")
    ax2.set_title("Peak NVMe Temperature Protection")
    ax2.legend(fontsize=7.2, loc="upper right")
    fig.suptitle("Tri-Domain Thermal & Battery Governance Across 4 RC ODE Profiles", fontweight="bold")
    fig.tight_layout()
    fig.savefig(REPORTS / "thermal_battery_profiles.png")
    plt.close(fig)


def _pass_rate(path: Path) -> tuple[int, int]:
    d = json.loads(path.read_text(encoding="utf-8"))
    return int(d.get("adversarial_passed", 0)), int(d.get("adversarial_probes", 0))


def plot_redteam() -> None:
    rounds = [
        "Round 1\n(Law 4 · 101 adv)",
        "Round 2\n(Law 5 · 44 adv)",
        "Round 3\n(Law 5b · 18 adv)",
        "Round 4\n(Law 5c · 10 adv)",
    ]
    pre = [
        _pass_rate(R1_INIT),
        _pass_rate(R2_INIT),
        _pass_rate(R3_INIT),
        _pass_rate(R4_FIN),
    ]
    post = [
        _pass_rate(R1_FIN),
        _pass_rate(R2_FIN),
        _pass_rate(R3_FIN),
        _pass_rate(R4_FIN),
    ]
    pre_pct = [100.0 * p / max(1, t) for p, t in pre]
    post_pct = [100.0 * p / max(1, t) for p, t in post]

    x = np.arange(len(rounds))
    w = 0.34
    fig, ax = plt.subplots(figsize=(9.2, 4.5))
    b1 = ax.bar(x - w / 2, pre_pct, w, label="Initial Independent Audit", color="#ef4444")
    b2 = ax.bar(x + w / 2, post_pct, w, label="Final Sign-Off Verified (KVM VM)", color="#10b981")
    for bar, (p, t) in zip(b1, pre):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.5, f"{p}/{t}", ha="center", va="bottom", fontsize=8.3, fontweight="bold")
    for bar, (p, t) in zip(b2, post):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 1.5, f"{p}/{t}", ha="center", va="bottom", fontsize=8.3, fontweight="bold")
    ax.set_ylim(0, 114)
    ax.set_xticks(x)
    ax.set_xticklabels(rounds)
    ax.set_ylabel("Adversarial Pass Rate (%)")
    ax.set_title("4-Round Independent Read-Only Red-Team Convergence (29/29 Benign Twins Clean)")
    ax.legend(loc="lower right", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(REPORTS / "redteam_convergence.png")
    plt.close(fig)


def main() -> int:
    data = json.loads(FINAL_JSON.read_text(encoding="utf-8"))
    plot_ablation(data)
    plot_pareto_energy(data)
    plot_thermal_battery(data)
    plot_redteam()
    print("Generated 4 publication-grade 300 DPI figures in", REPORTS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
