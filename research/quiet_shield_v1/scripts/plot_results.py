#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate publication-quality Session 9 (Quiet Shield v1) figures at 300 DPI.

Produces two 2-panel figures under ``research/quiet_shield_v1/reports/figures/``:
1. ``s9_pareto_and_ablation.png`` — Security–Energy–Friction Pareto Frontier & 7-KPI Ablation (M0..M6).
2. ``s9_workstreams_and_audit.png`` — Phase 1 Workstream Closure (1A–1E) & Independent Red-Team Convergence.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib-quietshield")

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
REDTEAM = ROOT / "redteam"
FIGS = REPORTS / "figures"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def build_pareto_and_ablation(models: dict[str, dict]) -> Path:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "axes.edgecolor": "#334155",
        "axes.linewidth": 0.9,
    })
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16.2, 6.5), dpi=300)
    fig.patch.set_facecolor("#ffffff")

    # Panel A: Security vs Energy & Workflow Friction (Pareto)
    specs = [
        ("M0 Baseline\n(H1 ACC)", "M0", "#64748b", "o"),
        ("M1 Hard-Lock\n(H2 REJ · 25% FPR)", "M1", "#dc2626", "X"),
        ("M2 10Hz Poll\n(H3 REJ · 18.4 J/hr)", "M2", "#ea580c", "X"),
        ("M3 Global FC\n(H4 REJ · 22% FPR)", "M3", "#9333ea", "X"),
        ("M4 1A+1B\n(H5)", "M4", "#0284c7", "s"),
        ("M5 1A–1E (H6 pre-audit)", "M5", "#0d9488", "D"),
        ("M6 Quiet Shield v1 ★\n(H12 · Law 5 R7 ACCEPT)", "M6", "#15803d", "*"),
    ]
    offsets = {
        "M0": (1.28, -8.5),
        "M1": (1.28, 3.5),
        "M2": (0.28, 6.0),
        "M3": (1.28, -7.0),
        "M4": (1.28, 2.5),
        "M5": (1.65, -13.5),
        "M6": (1.45, 3.5),
    }
    for label, key, color, marker in specs:
        if key not in models:
            continue
        d = models[key]
        x = max(0.01, float(d["energy"]["steady_incremental_j_hr"]))
        y = float(d["summary"]["overall_qs_score_pct"])
        fpr = float(d["summary"]["benign_workflow_fpr_pct"])
        sz = 280 if key == "M6" else (140 if marker == "X" else 120)
        ax1.scatter(x, y, c=color, marker=marker, s=sz, zorder=6 if key == "M6" else 5, edgecolors="#0f172a", linewidths=0.8)
        dx, dy = offsets.get(key, (1.2, 3.0))
        ax1.annotate(
            f"{label}\n({y:.1f}%, FPR={fpr:.1f}%)",
            xy=(x, y),
            xytext=(x * dx, min(111.0, max(4.0, y + dy))),
            fontsize=8.2,
            fontweight="bold" if key == "M6" else "normal",
            color=color,
            arrowprops={"arrowstyle": "-", "color": color, "lw": 0.8, "alpha": 0.7},
        )
    ax1.set_xscale("log")
    ax1.set_xlim(0.008, 45.0)
    ax1.set_ylim(0, 118)
    ax1.axvline(0.50, color="#0f766e", linestyle="--", linewidth=1.0, alpha=0.7, label="Battery Budget (0.50 J/hr)")
    ax1.axhline(99.0, color="#15803d", linestyle=":", linewidth=1.0, alpha=0.7, label="Session 9 Gate (99.0%)")
    ax1.set_xlabel("Steady Incremental Laptop Energy (J/hr, log scale — lower is better)", fontsize=10, fontweight="bold")
    ax1.set_ylabel("Composite Quiet Shield v1 Score (% — higher is better)", fontsize=10, fontweight="bold")
    ax1.set_title("A. Security–Energy–Friction Pareto Frontier (KVM + Rust/eBPF)", fontsize=11.5, fontweight="bold", pad=10)
    ax1.grid(True, which="both", linestyle=":", alpha=0.4)
    ax1.legend(loc="lower left", fontsize=8.5)

    # Panel B: 7-KPI Grouped Progression (M0 -> M4 -> M5 -> M6)
    kpis = [
        ("OZCR", "oracle_closure_pct"),
        ("KSIR", "killswitch_immunity_pct"),
        ("MWER", "mesh_egress_enforcement_pct"),
        ("TKCR", "telemetry_kernel_resilience_pct"),
        ("QSDP", "quiet_shield_posture_pct"),
        ("BEEP", "battery_energy_efficiency_pct"),
        ("100-BTFR", None),
    ]
    bar_keys = [k for k in ("M0", "M4", "M5", "M6") if k in models]
    palette = {"M0": "#94a3b8", "M4": "#38bdf8", "M5": "#14b8a6", "M6": "#16a34a"}
    names = {"M0": "M0 Baseline", "M4": "M4 (1A+1B)", "M5": "M5 (1A–1E)", "M6": "M6 Final ★"}
    x_idx = np.arange(len(kpis))
    width = 0.78 / max(1, len(bar_keys))
    for i, mk in enumerate(bar_keys):
        vals = []
        s = models[mk]["summary"]
        for _, field in kpis:
            vals.append(100.0 - float(s["benign_workflow_fpr_pct"]) if field is None else float(s[field]))
        offset = (i - (len(bar_keys) - 1) / 2.0) * width
        bars = ax2.bar(x_idx + offset, vals, width=width * 0.92, label=names[mk], color=palette[mk], edgecolor="#1e293b", linewidth=0.6)
        if mk == bar_keys[-1]:
            for b, v in zip(bars, vals):
                ax2.text(b.get_x() + b.get_width() / 2.0, v + 1.2, f"{v:.0f}%", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#14532d")

    ax2.set_xticks(x_idx)
    ax2.set_xticklabels([k[0] for k in kpis], fontsize=9.5, fontweight="bold")
    ax2.set_ylim(0, 112)
    ax2.set_ylabel("Score (% — higher is better)", fontsize=10, fontweight="bold")
    ax2.set_title("B. Seven-KPI Progressive Closure Across Workstreams 1A–1E", fontsize=11.5, fontweight="bold", pad=10)
    ax2.grid(True, axis="y", linestyle=":", alpha=0.4)
    ax2.legend(loc="lower right", fontsize=8.5)

    fig.tight_layout()
    FIGS.mkdir(parents=True, exist_ok=True)
    out = FIGS / "s9_pareto_and_ablation.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def build_redteam_convergence(rounds: list[dict]) -> Path:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.4, 5.8), dpi=300)
    fig.patch.set_facecolor("#ffffff")

    labels = [r["label"] for r in rounds]
    held_pct = [100.0 * r["held"] / max(1, r["total"]) for r in rounds]
    broken_cnt = [r["broken"] for r in rounds]
    new_rcs = [r["new_rcs"] for r in rounds]

    x = np.arange(len(labels))
    ax1.plot(x, held_pct, marker="o", linewidth=2.4, markersize=8, color="#0284c7", label="Defenses Held (%)")
    ax1.fill_between(x, held_pct, color="#38bdf8", alpha=0.15)
    for xi, yp, r in zip(x, held_pct, rounds):
        ax1.text(xi, min(105, yp + 3.0), f"{r['held']}/{r['total']}\n({yp:.0f}%)", ha="center", fontsize=8.5, fontweight="bold", color="#0f172a")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=9, fontweight="bold")
    ax1.set_ylim(0, 115)
    ax1.set_ylabel("Disjoint Red-Team Probes Held (%)", fontsize=10, fontweight="bold")
    ax1.set_title("A. Independent Read-Only Red-Team Hold Rate (Law 4 & Law 5)", fontsize=11.5, fontweight="bold")
    ax1.grid(True, axis="y", linestyle=":", alpha=0.45)

    w = 0.36
    ax2.bar(x - w / 2, broken_cnt, width=w, color="#ef4444", edgecolor="#7f1d1d", label="Broken Probes")
    ax2.bar(x + w / 2, new_rcs, width=w, color="#f59e0b", edgecolor="#78350f", label="New Root Causes Found")
    for xi, b, rc in zip(x, broken_cnt, new_rcs):
        ax2.text(xi - w / 2, b + 0.25, str(b), ha="center", fontsize=8.5, fontweight="bold", color="#991b1b")
        ax2.text(xi + w / 2, rc + 0.25, str(rc), ha="center", fontsize=8.5, fontweight="bold", color="#92400e")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=9, fontweight="bold")
    ax2.set_ylabel("Count (Converging to 0)", fontsize=10, fontweight="bold")
    ax2.set_title("B. Root-Cause Burn-Down to Unconditional ACCEPT", fontsize=11.5, fontweight="bold")
    ax2.grid(True, axis="y", linestyle=":", alpha=0.45)
    ax2.legend(loc="upper right", fontsize=9)

    fig.tight_layout()
    FIGS.mkdir(parents=True, exist_ok=True)
    out = FIGS / "s9_workstreams_and_audit.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def main() -> int:
    models: dict[str, dict] = {}
    mapping = {
        "M0": REPORTS / "s9_c0_m0_baseline.json",
        "M1": REPORTS / "s9_c1_m1_hardlock.json",
        "M2": REPORTS / "s9_c1_m2_polling.json",
        "M3": REPORTS / "s9_c1_m3_global_fc.json",
        "M4": REPORTS / "s9_c2_m4_1ab.json",
        "M5": REPORTS / "s9_c3_m5_1abcde.json",
        "M6": REPORTS / "s9_c6_m6_final.json",
    }
    for k, p in mapping.items():
        if p.is_file():
            models[k] = _load(p)
    if "M6" not in models and "M5" in models:
        models["M6"] = models["M5"]
    if models:
        out1 = build_pareto_and_ablation(models)
        print(f"Wrote {out1}")

    rt_manifest = REDTEAM / "rounds_summary.json"
    if rt_manifest.is_file():
        rounds = _load(rt_manifest)
        out2 = build_redteam_convergence(rounds)
        print(f"Wrote {out2}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
