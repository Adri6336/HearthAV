#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate 4 publication-grade 300-DPI figures for HearthScale v1 (Session 17).

Reads live JSON outputs from:
  - research/hearthscale_v1/reports/c0_kvm/c0_baseline.json
  - research/hearthscale_v1/reports/m6_final/m6_final.json
  - research/hearthscale_v1/reports/m6_final/host_idle_latency.json (optional)
  - research/hearthscale_v1/redteam/r{1,2,3}_kvm/*.json
  - /tmp/m6_audit.json, /tmp/m6_backtest.json (optional fallback to recorded constants)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[3]
HS1_ROOT = REPO_ROOT / "research" / "hearthscale_v1"
OUT_DIR = HS1_ROOT / "reports" / "figures"

# Consistent colorblind-safe Okabe-Ito-inspired palette
C_C0 = "#C0392B"       # muted crimson (baseline / legacy)
C_M6 = "#1B7F79"       # deep teal (HearthScale v1 M6★)
C_ACC = "#2E86AB"      # steel blue (secondary / host / DRH)
C_GOLD = "#D9822B"     # amber (revised / target / warning)
C_GRAY = "#6B7280"     # neutral slate
C_BG = "#F8FAFC"       # crisp light panel tint
C_GREEN = "#2A9D8F"    # pass / accepted


def _load_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _setup_style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 9.5,
        "axes.titlesize": 11,
        "axes.titleweight": "bold",
        "axes.labelsize": 9.5,
        "axes.facecolor": C_BG,
        "axes.edgecolor": "#CBD5E1",
        "axes.grid": True,
        "grid.color": "#E2E8F0",
        "grid.linewidth": 0.7,
        "figure.facecolor": "white",
        "savefig.dpi": 300,
        "savefig.bbox": "tight",
    })


def fig1_ablation(c0: dict, m6: dict, audit: dict) -> Path:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.4), gridspec_kw={"width_ratios": [1.85, 1.0]})

    # Normalized governance KPIs (0-100%, higher = better)
    c0_s = c0["summary"]
    m6_s = m6["summary"]
    labels = [
        "100 - PC_sub\n(decoupling)",
        "Acyclic Sub.\n(100 if SCC=1)",
        "Directed DL_DRH\n(×100, Mo 2016)",
        "CogC>50 Catch\n(100 - FNR)",
        "Polyglot Ratchet\nCoverage",
        "Single-Site Reg.\n(1 - (k-1)/10)",
        "ABI Coverage\n(all 38 asserts)",
        "TCB & Legacy\nBPF Freeze",
        "Blocking Adv.\nEvasion Catch",
    ]
    c0_vals = [
        100.0 - c0_s["subsystem_pc_pct"],
        0.0,
        10.01,  # exact transitive Mo et al. (ICSE 2016) C0 score
        100.0 - c0_s["new_cogc50_fnr_pct"],
        c0_s["polyglot_ratchet_cov_pct"],
        0.0,
        c0_s["crosslang_abi_cov_pct"],
        c0_s["tcb_frozen_pass_pct"],
        0.0,
    ]
    m6_vals = [
        100.0 - m6_s["subsystem_pc_pct"],
        100.0 if m6_s["max_subsystem_scc"] == 1 else 0.0,
        m6_s["py_dl_drh"] * 100.0,
        100.0 - m6_s["new_cogc50_fnr_pct"],
        m6_s["polyglot_ratchet_cov_pct"],
        100.0 if m6_s["manual_inventory_sites"] == 1 else 0.0,
        m6_s["crosslang_abi_cov_pct"],
        m6_s["tcb_frozen_pass_pct"],
        m6["adversarial_governance"]["adv_catch_pct"],
    ]

    y = np.arange(len(labels))
    h = 0.36
    b1 = ax1.barh(y + h / 2, c0_vals, h, color=C_C0, alpha=0.88, label="C0 Baseline (fcc12b4, KVM)")
    b2 = ax1.barh(y - h / 2, m6_vals, h, color=C_M6, alpha=0.92, label="M6★ Final (193f56b9, KVM)")

    for bar, v in zip(b1, c0_vals):
        ax1.text(min(v + 1.2, 102), bar.get_y() + bar.get_height() / 2, f"{v:.1f}%", va="center", fontsize=7.6, color="#7F1D1D")
    for bar, v in zip(b2, m6_vals):
        ax1.text(min(v + 1.2, 102), bar.get_y() + bar.get_height() / 2, f"{v:.1f}%", va="center", fontsize=7.6, color="#0F4C48", fontweight="bold")

    ax1.set_yticks(y)
    ax1.set_yticklabels(labels, fontsize=8.4)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 114)
    ax1.set_xlabel("Normalized Governance Score (%)  —  Higher is Better")
    ax1.set_title("A. C0 Baseline vs. M6★ Final Across 9 KPIs")
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, frameon=True, fontsize=8.2)
    ax1.grid(axis="y", visible=False)

    # Panel B: AHI indices (structural audit vs composite benchmark)
    idx_labels = [
        "AHI_DRH\n(structural\naudit)",
        "AHI_undir\n(structural\naudit)",
        "AHI_DRH\n(composite\nbench)",
        "AHI_undir\n(composite\nbench)",
    ]
    ahi_c0 = [19.17, 23.25, c0["informational_indices"]["ahi_drh"], c0["informational_indices"]["ahi_undir"]]
    ahi_m6 = [
        float(audit.get("ahi_drh", 66.07)),
        float(audit.get("ahi_undir", 56.37)),
        m6["informational_indices"]["ahi_drh"],
        m6["informational_indices"]["ahi_undir"],
    ]
    x = np.arange(len(idx_labels))
    w = 0.36
    r1 = ax2.bar(x - w / 2, ahi_c0, w, color=C_C0, alpha=0.88, label="C0 Baseline")
    r2 = ax2.bar(x + w / 2, ahi_m6, w, color=C_M6, alpha=0.92, label="M6★ Final")
    for bar, v in zip(r1, ahi_c0):
        ax2.text(bar.get_x() + bar.get_width() / 2, v + 1.5, f"{v:.1f}", ha="center", fontsize=8.0, color="#7F1D1D")
    for bar, v in zip(r2, ahi_m6):
        ax2.text(bar.get_x() + bar.get_width() / 2, v + 1.5, f"{v:.1f}", ha="center", fontsize=8.0, color="#0F4C48", fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels(idx_labels, fontsize=8.2)
    ax2.set_ylim(0, 96)
    ax2.set_ylabel("Architecture Health Index (0–100)")
    ax2.set_title("B. Composite Health Indices (DRH vs. Undir.)")
    ax2.legend(loc="upper left", frameon=True, fontsize=8.2)
    ax2.grid(axis="x", visible=False)

    fig.suptitle("HearthScale v1 (Session 17): End-to-End Governance Ablation (C0 → M6★)", fontsize=13, fontweight="bold", y=1.01)
    out = OUT_DIR / "fig1_ablation_m0_to_m6.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig2_dsm_scc(c0: dict, m6: dict) -> Path:
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(14.4, 4.7), gridspec_kw={"width_ratios": [1.05, 1.15, 1.2]})

    # Panel A: Coupling & cycles before vs after
    metrics = ["PC_sub (%)", "Max SCC\n(×10 scale)", "Upward Edges\n(×3 scale)"]
    before = [c0["summary"]["subsystem_pc_pct"], c0["summary"]["max_subsystem_scc"] * 10, c0["structural_dsm"]["upward_stratum_edges"] * 3]
    after = [m6["summary"]["subsystem_pc_pct"], m6["summary"]["max_subsystem_scc"] * 10, m6["structural_dsm"]["upward_stratum_edges"] * 3]
    raw_b = ["91.0%", "9 / 10", "29"]
    raw_a = ["37.5%", "1 / 12", "0"]
    x = np.arange(len(metrics))
    w = 0.35
    b1 = ax1.bar(x - w / 2, before, w, color=C_C0, alpha=0.88, label="C0 (10-unit knot)")
    b2 = ax1.bar(x + w / 2, after, w, color=C_M6, alpha=0.92, label="M6★ (12-unit DAG)")
    for bar, txt in zip(b1, raw_b):
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2.0, txt, ha="center", fontsize=8.3, fontweight="bold", color="#7F1D1D")
    for bar, txt in zip(b2, raw_a):
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2.0, txt, ha="center", fontsize=8.3, fontweight="bold", color="#0F4C48")
    ax1.set_xticks(x)
    ax1.set_xticklabels(metrics, fontsize=8.6)
    ax1.set_ylim(0, 108)
    ax1.set_ylabel("Value (scaled for comparison)")
    ax1.set_title("A. Cycle & Coupling Elimination (O1)")
    ax1.legend(loc="upper right", fontsize=8.0)
    ax1.grid(axis="x", visible=False)

    # Panel B: H6 falsification vs H6b directed DRH DL
    dl_labels = ["Py Root\nDL_undir (H6)", "Py Root\nDL_DRH (H6b)", "Subsystem\nDL_DRH (O1)"]
    dl_c0 = [c0["informational_indices"]["py_dl_undir"], 0.1001, 0.0]
    dl_m6 = [m6["informational_indices"]["py_dl_undir"], m6["summary"]["py_dl_drh"], 0.4583]
    x2 = np.arange(len(dl_labels))
    d1 = ax2.bar(x2 - w / 2, dl_c0, w, color=C_C0, alpha=0.88, label="C0 Baseline")
    d2 = ax2.bar(x2 + w / 2, dl_m6, w, color=[C_GOLD, C_M6, C_M6], alpha=0.92, label="M6★ Final")
    ax2.axhline(0.25, color=C_GOLD, linestyle="--", linewidth=1.1, label="H6 Gate (0.25)")
    ax2.axhline(0.40, color=C_ACC, linestyle=":", linewidth=1.2, label="H6b Gate (0.40)")
    for bar, v in zip(d1, dl_c0):
        ax2.text(bar.get_x() + bar.get_width() / 2, v + 0.018, f"{v:.4f}", ha="center", fontsize=7.6, color="#7F1D1D")
    for bar, v, tag in zip(d2, dl_m6, ["0.1348\n(FAIL)", "0.6231\n(6.22×)", "0.4583\n(PASS)"]):
        ax2.text(bar.get_x() + bar.get_width() / 2, v + 0.018, tag, ha="center", fontsize=7.6, fontweight="bold", color="#0F172A")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(dl_labels, fontsize=8.3)
    ax2.set_ylim(0, 0.78)
    ax2.set_ylabel("Decoupling Level (Mo et al., ICSE 2016)")
    ax2.set_title("B. H6 Falsified vs. H6b Directed DL_DRH")
    ax2.legend(loc="upper left", fontsize=7.5)
    ax2.grid(axis="x", visible=False)

    # Panel C: 4-stratum DAG schematic (downward-only edges)
    ax3.set_xlim(0, 10)
    ax3.set_ylim(0, 10)
    ax3.axis("off")
    ax3.set_title("C. Refined H5c 12-Unit 4-Stratum DAG", pad=6)
    strata = [
        (8.0, "S3 · Apps & Release", "desktop_ux, build_release_qa, offline_boot_rescue", "#DBEAFE", "#1E40AF"),
        (5.6, "S2 · Engines & Policy", "audit_policy_orch, bash_inspector, hearth_immune,\nmonitoring_response", "#CCFBF1", "#0F766E"),
        (3.2, "S1 · Core Scanning/BPF", "scanning_engines, unified_core_bpf,\nlegacy_kernel_confinement", "#FEF3C7", "#92400E"),
        (0.8, "S0 · Pure Substrates", "integrity_substrate, ui_primitives (0 upward)", "#DCFCE7", "#166534"),
    ]
    for y0, title, units, fc, ec in strata:
        box = mpatches.FancyBboxPatch((0.35, y0), 9.3, 1.55, boxstyle="round,pad=0.12,rounding_size=0.22", facecolor=fc, edgecolor=ec, linewidth=1.4)
        ax3.add_patch(box)
        ax3.text(5.0, y0 + 1.07, title, ha="center", va="center", fontsize=8.4, fontweight="bold", color=ec)
        ax3.text(5.0, y0 + 0.48, units, ha="center", va="center", fontsize=7.1, color="#1E293B")
    for y_hi in (8.0, 5.6, 3.2):
        ax3.annotate("", xy=(5.0, y_hi - 0.80), xytext=(5.0, y_hi - 0.04), arrowprops=dict(arrowstyle="->", color="#334155", lw=1.8))
    ax3.text(5.0, 0.22, "Only downward dependencies allowed · 0 cycles · 0 upward edges", ha="center", fontsize=7.4, style="italic", color="#475569")

    fig.suptitle("Structural Architecture: Breaking the 9-Subsystem Mutual Cycle with 7 Edge Inversions", fontsize=12.8, fontweight="bold", y=1.01)
    out = OUT_DIR / "fig2_dsm_scc_before_after.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig3_goodhart_latency(c0: dict, m6: dict, host_idle: dict | None) -> Path:
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(14.4, 4.7), gridspec_kw={"width_ratios": [1.15, 1.15, 1.1]})

    # Panel A: Goodhart, Ratchets, Single-site reg, ABI
    cats = ["CogC>50\nFNR (%)\n↓ better", "Polyglot\nRatchets\n(%) ↑", "ABI All 38\nAsserts\n(%) ↑", "ABI Active\nCore 32/32\n(%) ↑"]
    c0_v = [c0["summary"]["new_cogc50_fnr_pct"], c0["summary"]["polyglot_ratchet_cov_pct"], c0["summary"]["crosslang_abi_cov_pct"], c0["informational_indices"]["active_core_abi_cov_pct"]]
    m6_v = [m6["summary"]["new_cogc50_fnr_pct"], m6["summary"]["polyglot_ratchet_cov_pct"], m6["summary"]["crosslang_abi_cov_pct"], m6["informational_indices"]["active_core_abi_cov_pct"]]
    x = np.arange(len(cats))
    w = 0.36
    b1 = ax1.bar(x - w / 2, c0_v, w, color=C_C0, alpha=0.88, label="C0 Baseline")
    b2 = ax1.bar(x + w / 2, m6_v, w, color=C_M6, alpha=0.92, label="M6★ Final")
    for bar, v in zip(b1, c0_v):
        ax1.text(bar.get_x() + bar.get_width() / 2, v + 1.8, f"{v:.1f}%", ha="center", fontsize=7.6, color="#7F1D1D")
    for bar, v in zip(b2, m6_v):
        ax1.text(bar.get_x() + bar.get_width() / 2, v + 1.8, f"{v:.1f}%", ha="center", fontsize=7.6, fontweight="bold", color="#0F4C48")
    ax1.set_xticks(x)
    ax1.set_xticklabels(cats, fontsize=8.0)
    ax1.set_ylim(0, 115)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("A. Goodhart Blind Spot & ABI Coverage")
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, -0.20), ncol=2, frameon=True, fontsize=7.8)
    ax1.grid(axis="x", visible=False)

    # Panel B: gen_docs.py --check latency (log scale)
    lat_labels = ["C0 KVM\nUncached", "M6 KVM\nCold Fill", "M6 KVM\nWarm p99", "M6 KVM\nWarm p50"]
    lat_vals = [
        c0["summary"]["warm_fitness_p99_ms"],
        m6["fitness_suite_latency"]["cold_ms"],
        m6["fitness_suite_latency"]["warm_p99_ms"],
        m6["fitness_suite_latency"]["warm_p50_ms"],
    ]
    lat_colors = [C_C0, C_GRAY, C_GOLD, C_M6]
    if host_idle and host_idle.get("median_ms"):
        lat_labels.append("M6 Host\nWarm Med")
        lat_vals.append(float(host_idle["median_ms"]))
        lat_colors.append(C_ACC)
    x2 = np.arange(len(lat_labels))
    bars = ax2.bar(x2, lat_vals, 0.6, color=lat_colors, alpha=0.92)
    ax2.axhline(500.0, color=C_GREEN, linestyle="--", linewidth=1.2, label="H9b SLA (500 ms)")
    ax2.set_yscale("log")
    for bar, v in zip(bars, lat_vals):
        ax2.text(bar.get_x() + bar.get_width() / 2, v * 1.18, f"{v:,.0f} ms", ha="center", fontsize=7.6, fontweight="bold", color="#0F172A")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(lat_labels, fontsize=7.8)
    ax2.set_ylim(100, 90000)
    ax2.set_ylabel("Latency (ms, log scale)")
    ax2.set_title("B. Fitness Gate Latency (SHA-256 Cache)")
    ax2.legend(loc="upper right", fontsize=7.8)
    ax2.grid(axis="x", visible=False)

    # Panel C: Hostile 256 KiB parser-bomb stress tests (Red-Team R3 KVM)
    stress_names = ["R2-30\nRust cfg\n(257 KB)", "R2-31\nRust fn\n(262 KB)", "R2-32\nPy match\n(262 KB)", "R3-03\nRust <\n(262 KB)", "R3-15\nC escapes\n(252 KB)", "R3-16\nPy tern.\n(87 KB)"]
    stress_ms = [152.7, 156.7, 117.3, 154.5, 116.0, 179.1]
    y3 = np.arange(len(stress_names))
    ax3.barh(y3, stress_ms, 0.6, color=C_ACC, alpha=0.9)
    ax3.axvline(250.0, color=C_C0, linestyle="--", linewidth=1.2, label="250 ms SLA")
    for i, v in enumerate(stress_ms):
        ax3.text(v + 4.0, i, f"{v:.1f} ms", va="center", fontsize=7.8, fontweight="bold", color="#0F172A")
    ax3.set_yticks(y3)
    ax3.set_yticklabels(stress_names, fontsize=7.6)
    ax3.invert_yaxis()
    ax3.set_xlim(0, 290)
    ax3.set_xlabel("KVM Elapsed Time (ms) — 0 Crashes")
    ax3.set_title("C. R3 Hostile Parser Bombs (vs. ~642 s O(n²))")
    ax3.legend(loc="lower right", fontsize=7.8)
    ax3.grid(axis="y", visible=False)

    fig.suptitle("Closed Goodhart Blind Spots, Content-SHA-256 Caching & Linear-Time Hardening", fontsize=12.8, fontweight="bold", y=1.01)
    out = OUT_DIR / "fig3_goodhart_cogc_and_cache_latency.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def fig4_cirs_redteam(backtest: dict) -> Path:
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15.0, 5.2), gridspec_kw={"width_ratios": [1.2, 1.08, 1.25], "wspace": 0.34})

    # Panel A: Context-Pack Slicer compression per subsystem (max sample per unit vs mean)
    cp = backtest.get("context_packs", {})
    samples = cp.get("samples", [])
    by_sub: dict[str, list[float]] = {}
    for s in samples:
        by_sub.setdefault(s["subsystem"], []).append(float(s["pack_loc"]))
    sub_names = sorted(by_sub.keys(), key=lambda k: np.mean(by_sub[k]))
    sub_means = [float(np.mean(by_sub[k])) for k in sub_names]
    total_prod = float(cp.get("total_py_plus_rust_loc", 306812))
    y1 = np.arange(len(sub_names))
    ax1.barh(y1, sub_means, 0.65, color=C_M6, alpha=0.88)
    ax1.axvline(float(cp.get("mean_pack_loc", 8521.8)), color=C_GOLD, linestyle="--", linewidth=1.2, label=f"Mean: {cp.get('mean_pack_loc', 8521.8):,.0f} LOC\n({cp.get('mean_compression_factor_vs_prod', 36.0):.1f}× smaller)")
    for i, v in enumerate(sub_means):
        ax1.text(v + 300, i, f"{v:,.0f}", va="center", fontsize=7.0, color="#0F172A")
    ax1.set_yticks(y1)
    ax1.set_yticklabels([n.replace("_", " ") for n in sub_names], fontsize=6.9)
    ax1.invert_yaxis()
    ax1.set_xlim(0, max(sub_means) * 1.26 if sub_means else 30000)
    ax1.set_xlabel(f"Mean Pack LOC (vs. {total_prod:,.0f} Py+Rust LOC)")
    ax1.set_title("A. Context-Pack Slicer (100% Contract Cov.)", fontsize=10.3)
    ax1.legend(loc="upper right", fontsize=7.2, frameon=True)
    ax1.grid(axis="y", visible=False)

    # Panel B: CIRS Router & Sentinel 70/30 chronological backtest
    rs = backtest.get("router_and_sentinel", {})
    b_labels = ["H11\nHR Recall\n(initial)", "H11b\nHR Recall\n(bulk≥6)", "X-Lang\nRecall", "Fast-Path\nT0+T1", "Sentinel\nPrec@3\n(H12)", "Sentinel\nHit@3\n(H12b)"]
    b_vals = [88.89, float(rs.get("hr_recall_pct", 100.0)), float(rs.get("xlang_recall_pct", 100.0)), float(rs.get("fast_path_t01_pct", 25.68)), float(rs.get("sentinel_prec_at_3_pct", 25.26)), float(rs.get("sentinel_hit_at_3_pct", 39.58))]
    b_cols = [C_GOLD, C_M6, C_M6, C_ACC, C_C0, C_GREEN]
    x2 = np.arange(len(b_labels))
    bars = ax2.bar(x2, b_vals, 0.62, color=b_cols, alpha=0.92)
    ax2.axhline(90.0, color=C_ACC, linestyle="--", linewidth=0.9, label="HR Recall Gate (90%)")
    ax2.axhline(60.0, color=C_C0, linestyle=":", linewidth=0.9, label="H12 Block Gate (60%)")
    for bar, v in zip(bars, b_vals):
        ax2.text(bar.get_x() + bar.get_width() / 2, v + 1.8, f"{v:.1f}%", ha="center", fontsize=7.2, fontweight="bold", color="#0F172A")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(b_labels, fontsize=7.1)
    ax2.set_ylim(0, 114)
    ax2.set_ylabel("Percentage (%)")
    ax2.set_title("B. CIRS & Sentinel (70/30 Backtest, n=856)", fontsize=10.3)
    ax2.legend(loc="upper right", fontsize=7.0)
    ax2.grid(axis="x", visible=False)

    # Panel C: 3-Round Red-Team Convergence with Clopper-Pearson 95% CIs
    rt_dir = HS1_ROOT / "redteam"
    r1_pre = _load_json(rt_dir / "r1_kvm/redteam_r1_results.json")["summary"]
    r2_pre = _load_json(rt_dir / "r2_kvm/redteam_r2_results.json")["summary"]
    r1_fin = _load_json(rt_dir / "r3_kvm/r1_results.json")["summary"]
    r2_fin = _load_json(rt_dir / "r3_kvm/r2_results.json")["summary"]
    r3_fin = _load_json(rt_dir / "r3_kvm/r3_results.json")["summary"]

    # Combined RT (R1+R2+R3 final = 115/124)
    rt_labels = ["R1\n(n=76)", "R2 Unseen\n(n=32)", "R3 Unseen\n(n=16)", "Combined RT\n(n=124)", "Benign FP\n(n=33)"]
    pre_pts = [r1_pre["evasion_catch_rate_pct"], r2_pre["evasion_catch_rate_pct"], np.nan, np.nan, 0.0]
    fin_pts = [r1_fin["evasion_catch_rate_pct"], r2_fin["evasion_catch_rate_pct"], r3_fin["evasion_catch_rate_pct"], 92.74, 0.0]
    fin_lo = [r1_fin["evasion_catch_ci95"]["low_pct"], r2_fin["evasion_catch_ci95"]["low_pct"], r3_fin["evasion_catch_ci95"]["low_pct"], 86.67, 0.0]
    fin_hi = [r1_fin["evasion_catch_ci95"]["high_pct"], r2_fin["evasion_catch_ci95"]["high_pct"], r3_fin["evasion_catch_ci95"]["high_pct"], 96.63, 10.58]

    x3 = np.arange(len(rt_labels))
    w3 = 0.34
    pre_draw = [0.0 if np.isnan(v) else v for v in pre_pts]
    for i, (pv, fv) in enumerate(zip(pre_pts, fin_pts)):
        if not np.isnan(pv) and i < 4:
            ax3.bar(x3[i] - w3 / 2, pv, w3, color=C_C0, alpha=0.82, label="Before Hardening" if i == 0 else None)
            ax3.text(x3[i] - w3 / 2, pv + 2.0, f"{pv:.1f}%", ha="center", fontsize=6.8, color="#7F1D1D")
        col = C_GREEN if i == 4 else C_M6
        xpos = x3[i] + w3 / 2 if (not np.isnan(pv) and i < 4) else x3[i]
        ax3.bar(xpos, fv, w3, color=col, alpha=0.92, label="After R3 Sign-Off (CP95)" if i == 0 else None)
        err_lo = max(0.0, fv - fin_lo[i])
        err_hi = max(0.0, fin_hi[i] - fv)
        ax3.errorbar(xpos, fv, yerr=[[err_lo], [err_hi]], fmt="none", ecolor="#0F172A", elinewidth=1.2, capsize=3.5)
        ax3.text(xpos, fin_hi[i] + 2.2, f"{fv:.1f}%", ha="center", fontsize=7.0, fontweight="bold", color="#0F172A")

    ax3.set_xticks(x3)
    ax3.set_xticklabels(rt_labels, fontsize=7.4)
    ax3.set_ylim(0, 114)
    ax3.set_ylabel("Rate (%) with Exact CP95 CI")
    ax3.set_title("C. Law 4/5/5b Red-Team (0 Overlap, 0/33 FP)", fontsize=10.3)
    ax3.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=True, fontsize=7.2)
    ax3.grid(axis="x", visible=False)

    fig.suptitle("AI-Era Operating Model (A4/O2) & Three-Round Independent Adversarial Audit", fontsize=12.8, fontweight="bold", y=1.01)
    out = OUT_DIR / "fig4_cirs_context_pack_and_redteam.png"
    fig.savefig(out)
    plt.close(fig)
    return out


def main() -> int:
    _setup_style()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    c0 = _load_json(HS1_ROOT / "reports/c0_kvm/c0_baseline.json")
    m6 = _load_json(HS1_ROOT / "reports/m6_final/m6_final.json")
    audit = _load_json(Path("/tmp/m6_audit.json"), {})
    backtest = _load_json(Path("/tmp/m6_backtest.json"), {})
    host_idle = _load_json(HS1_ROOT / "reports/m6_final/host_idle_latency.json", None)

    paths = [
        fig1_ablation(c0, m6, audit),
        fig2_dsm_scc(c0, m6),
        fig3_goodhart_latency(c0, m6, host_idle),
        fig4_cirs_redteam(backtest),
    ]
    for p in paths:
        print(f"Generated {p.relative_to(REPO_ROOT)} ({p.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
