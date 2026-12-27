#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate 4 publication-grade 300 DPI figures for HearthProbe Deep v1 (Session 13)."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

REPORTS = Path(__file__).resolve().parents[1] / "reports"
REDTEAM = Path(__file__).resolve().parents[1] / "redteam"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fig1_ablation() -> None:
    files = [
        ("M0\nFast", "s13_c0_m0.json"),
        ("M1\nEager", "s13_c0_m1.json"),
        ("M2\nDraft", "s13_c0_m2.json"),
        ("M3\nStream A", "s13_c1_m3.json"),
        ("M4\nA+B", "s13_c2_m4.json"),
        ("M5\nKVM", "s13_c2_m5.json"),
        ("M6★\nKVM", "s13_final_m6.json"),
        ("M6★\nHost", "s13_final_m6_host.json"),
    ]
    labels, overall, der, frr_ok, voi = [], [], [], [], []
    for lbl, fn in files:
        s = _load(REPORTS / fn)["summary"]
        labels.append(lbl)
        overall.append(s["overall_hpd_score_pct"])
        der.append(s["der_pct"])
        frr_ok.append(100.0 - s["frr_pct"])
        voi.append(s["voi_beep_pct"])

    x = np.arange(len(labels))
    w = 0.20
    fig, ax = plt.subplots(figsize=(11.5, 5.4), dpi=300)
    ax.bar(x - 1.5 * w, overall, w, label="Overall Composite %", color="#0f4c81")
    ax.bar(x - 0.5 * w, der, w, label="DER (Deep-Evasion Recall %)", color="#1f8a70")
    ax.bar(x + 0.5 * w, frr_ok, w, label="100 - FRR (Honesty %)", color="#d97706")
    ax.bar(x + 1.5 * w, voi, w, label="VOI Battery Score %", color="#7c3aed")
    for i, val in enumerate(overall):
        ax.text(x[i] - 1.5 * w, val + 1.2, f"{val:.1f}", ha="center", va="bottom", fontsize=7.5, fontweight="bold")
    ax.axhline(98.5, color="#dc2626", linestyle="--", linewidth=1.0, label="Gate 98.5%")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_ylim(0, 112)
    ax.set_ylabel("Score (%)")
    ax.set_title("HearthProbe Deep v1 (Session 13) — Controlled Ablation Ladder (M0 → M6★)")
    ax.grid(axis="y", alpha=0.25)
    ax.legend(loc="lower right", ncol=2, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(REPORTS / "m0_m6_ablation.png", dpi=300)
    plt.close(fig)


def fig2_pareto() -> None:
    models = [
        ("M0 Fast-Only", "s13_c0_m0.json", "#64748b", "o"),
        ("M1 Eager Deep", "s13_c0_m1.json", "#dc2626", "s"),
        ("M2 Draft Ungated", "s13_c0_m2.json", "#d97706", "^"),
        ("M5 VoI-Governed", "s13_c2_m5.json", "#2563eb", "D"),
        ("M6★ Hardened (KVM)", "s13_final_m6.json", "#059669", "*"),
    ]
    fig, ax = plt.subplots(figsize=(9.0, 5.2), dpi=300)
    for lbl, fn, col, mk in models:
        d = _load(REPORTS / fn)
        voi = d["categories"]["voi"]
        energy = float(voi["energy_j_hr"])
        grey_pct = 100.0 * voi["grey_threat_hits"] / max(1, voi["grey_threat_total"])
        wakes = voi["max_wakes_per_min"]
        sz = 260 if mk == "*" else 120
        ax.scatter(energy, grey_pct, s=sz, color=col, marker=mk, zorder=4, label=f"{lbl} ({energy:.2f} J/hr, {wakes} wakes/m)")
    ax.set_xscale("log")
    ax.set_xlabel("Deep-Scan Energy Cost (J/hr, log scale — lower is better)")
    ax.set_ylabel("Grey-Zone Threat Escalation Recall (%)")
    ax.set_ylim(0, 112)
    ax.set_title("HearthMesh CueKind::DeepProbe — Energy vs. Grey-Zone Threat Recall Pareto Frontier")
    ax.grid(True, which="both", alpha=0.25)
    ax.legend(loc="lower right", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(REPORTS / "pareto_energy_detection.png", dpi=300)
    plt.close(fig)


def fig3_info_theory() -> None:
    classes = [
        "x86 .text\n(benign)", "Text/Script\n(benign)", "Zlib\n(comp)",
        "LZMA\n(comp)", "CSPRNG\n(opaque)", "Stuffed\n(Mantovani)",
        "Base64\nCipher", "Repeat XOR\n(len 5-53)",
    ]
    h1 = [6.04, 4.57, 7.98, 7.99, 7.99, 4.49, 6.00, 7.30]
    m0 = [0, 0, 95, 100, 100, 0, 0, 0]
    m1_dual = [0, 0, 0, 0, 0, 100, 100, 100]  # Aghakhani-safe: opaque!=malware FP, 100% low-ent/b64/XOR!

    x = np.arange(len(classes))
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(10.6, 6.6), dpi=300, sharex=True)
    ax1.bar(x, h1, width=0.55, color="#3b82f6", alpha=0.85, label="Shannon H1 (bits/byte)")
    ax1.axhline(7.65, color="#dc2626", linestyle="--", linewidth=1.1, label="Legacy H1 > 7.65 gate")
    ax1.set_ylim(0, 9.2)
    ax1.set_ylabel("Entropy H1 (bits/B)")
    ax1.set_title("Higher-Order Info-Theory & Aghakhani-Safe Dual-Gated Separation (Prop. Exp 3 → S13 M6★)")
    ax1.grid(axis="y", alpha=0.25)
    ax1.legend(loc="upper left", fontsize=8.5)

    w = 0.36
    ax2.bar(x - w / 2, m0, w, color="#94a3b8", label="Legacy M0 Alert % (flags benign comp, misses 0/60)")
    ax2.bar(x + w / 2, m1_dual, w, color="#10b981", label="S13 Dual-Gated Alert % (0% benign/opaque FP, 100% evasion)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(classes, fontsize=8.5)
    ax2.set_ylim(0, 118)
    ax2.set_ylabel("Malicious/Evasion Flag (%)")
    ax2.grid(axis="y", alpha=0.25)
    ax2.legend(loc="upper left", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(REPORTS / "info_theory_separation.png", dpi=300)
    plt.close(fig)


def fig4_redteam() -> None:
    rounds = ["Round 1\n(Initial, REVISE)", "Round 1\n(Post-Blue Fix)", "Round 2\n(Unseen Gen, ACCEPT)"]
    adv_pct = [80.0, 100.0, 100.0]
    twin_fp = [15.79, 0.0, 0.0]
    rc_open = [12, 0, 0]

    x = np.arange(len(rounds))
    fig, ax1 = plt.subplots(figsize=(9.2, 5.0), dpi=300)
    w = 0.28
    b1 = ax1.bar(x - w / 2, adv_pct, w, color="#0f766e", label="Adversarial Probe Pass %")
    b2 = ax1.bar(x + w / 2, twin_fp, w, color="#dc2626", label="Benign-Twin FPR % (lower is better)")
    for b in (b1, b2):
        for rect in b:
            h = rect.get_height()
            ax1.text(rect.get_x() + rect.get_width() / 2, h + 1.5, f"{h:.1f}%", ha="center", va="bottom", fontsize=8.5)
    ax1.set_ylim(0, 118)
    ax1.set_xticks(x)
    ax1.set_xticklabels(rounds, fontsize=9.5)
    ax1.set_ylabel("Rate (%)")
    ax1.grid(axis="y", alpha=0.25)

    ax2 = ax1.twinx()
    ax2.plot(x, rc_open, color="#7c3aed", marker="o", linewidth=2.4, markersize=9, label="Open RC Defects")
    for xi, yi in zip(x, rc_open):
        ax2.text(xi, yi + 0.6, f"{yi} open", ha="center", color="#7c3aed", fontsize=8.5, fontweight="bold")
    ax2.set_ylim(-1, 15)
    ax2.set_ylabel("Open Root-Cause Defects", color="#7c3aed")

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="center right", fontsize=8.5)
    ax1.set_title("Independent Read-Only Red-Team Convergence (Laws 4 & 5 · 140 Disjoint Probes)")
    fig.tight_layout()
    fig.savefig(REPORTS / "redteam_convergence.png", dpi=300)
    plt.close(fig)


def main() -> int:
    fig1_ablation()
    fig2_pareto()
    fig3_info_theory()
    fig4_redteam()
    print("Generated 4 300-DPI figures in", REPORTS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
