#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pre-register falsifiable hypotheses H1-H12 for HearthAudit v1 (Session 18)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_am1 as tracker  # noqa: E402

HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "C0_BASELINE",
        "title": "Legacy static-only audit_schema.py covers >=25% of 72 metrics with mean_u <= 0.75",
        "owner_agent": "Corpus & Metrics Scientist (C0)",
        "branch": "research/am1/corpus",
        "status": "PROPOSED",
        "problem": "Initial auditing-methods toolkit only probes 6/72 static metrics (AM-38,41,61,63,64,70), leaving 66/72 unmeasured at u=1.0.",
        "hypothesis": "Static AST/manifest census alone suffices to evaluate >=25% of the 72-metric catalog and bring mean epistemic uncertainty <= 0.75.",
        "null_hypothesis": "H0: Static-only coverage is <25% (6/72 = 8.33%) and mean_u > 0.75 (0.9201), requiring live behavioral probes and dual-scope verdict algebra.",
        "acceptance_criteria": "exec_metric_cov_pct >= 25.0% AND mean_epistemic_u <= 0.75",
    },
    {
        "id": "H2",
        "cycle": "Stream A (C1)",
        "title": "Two-Layer Epistemic Verdict Algebra & Fail-Closed Axiom A1-A10 Enforcer",
        "owner_agent": "Stream A — Metrology & SAV-Audit",
        "branch": "research/am1/stream-a",
        "status": "PROPOSED",
        "problem": "Single global verdicts suffer cry-wolf fatigue while naive validators admit NaN/Inf, bool-as-int, self-report cloaking, and fake external u=0.",
        "hypothesis": "Dual-scope aggregation plus fail-closed Axiom A1-A10 validation catches 100% of anti-cheat bundles with 0% false rejections and preserves external-gap honesty.",
        "null_hypothesis": "H0: At least one metric-gaming bundle bypasses validation, a valid bundle fails, or an external HW/wild/human metric claims u < 0.50 without attestation.",
        "acceptance_criteria": "anticheat_catch_pct == 100.0% AND valid_fp_pct == 0.0% AND global_72_verdict never falsely VERIFIED",
    },
    {
        "id": "H3",
        "cycle": "Stream A (C1)",
        "title": "Merkle Hash-Chained Audit Ledger & Anytime-Valid SAV-Audit E-Detector",
        "owner_agent": "Stream A — Metrology & SAV-Audit",
        "branch": "research/am1/stream-a",
        "status": "PROPOSED",
        "problem": "Repeated CI/Red-Team peeking breaks fixed-horizon p-values, and mutable JSON files allow silent history rewriting or rollback.",
        "hypothesis": "Append-only Merkle hash-chained JSONL ledger + Waudby-Smith & Ramdas (2024) betting martingale / Shin-Ramdas-Rinaldo (2024) e-detector catches 100% of tampers, preserves Ville bound (CI_U <= 0.05), and detects -12pp regressions within <=15 commits.",
        "null_hypothesis": "H0: Tampered ledger verifies clean, empirical Ville crossing CI_U > 0.05 under H0, or power <95% on -12pp drift.",
        "acceptance_criteria": "ledger_tamper_catch_pct == 100.0% AND sav_ville_alpha_ci95_u <= 0.05 AND drift_power >= 95%",
    },
    {
        "id": "H4",
        "cycle": "Stream B (C2)",
        "title": "Raw character 5-gram MinHash (J >= 0.80) detects leaks with 0% minimal-pair twin FP",
        "owner_agent": "Stream B — Census & D12 Meta-Audit",
        "branch": "research/am1/stream-b",
        "status": "PROPOSED",
        "problem": "Exact SHA-256 disjointness misses paraphrased, commented, or identifier-renamed Red-Team probe leakage (AM-67).",
        "hypothesis": "Raw character 5-gram MinHash at Jaccard >= 0.80 catches >=90% of near-duplicate leaks while causing 0.0% false alarms on minimal-pair benign twins.",
        "null_hypothesis": "H0: Raw char 5-gram MinHash either misses identifier/comment rewrites (recall <90%) OR falsely flags short minimal-pair benign twins (twin FP > 0%).",
        "acceptance_criteria": "minhash_leak_recall_pct >= 90.0% AND minhash_twin_fp_pct == 0.0%",
    },
    {
        "id": "H5",
        "cycle": "Stream B (C2)",
        "title": "Live D12 Meta-Audit Engine across historical HearthAV sessions",
        "owner_agent": "Stream B — Census & D12 Meta-Audit",
        "branch": "research/am1/stream-b",
        "status": "PROPOSED",
        "problem": "Good-Turing unseen class probability, Chao1 lower bounds, AGDI, and dual-oracle kappa are not computed automatically over research history.",
        "hypothesis": "Read-only D12 meta-auditor computes AM-67/68/69/71 deterministically across all sessions in <=2.0 s with 0 crashes on partial legacy directories.",
        "null_hypothesis": "H0: Runtime >2.0 s, non-deterministic hash across replays, or crash on legacy/partial session layouts.",
        "acceptance_criteria": "runtime_s <= 2.0 AND deterministic_replay == True AND crashes == 0",
    },
    {
        "id": "H6",
        "cycle": "Stream B (C2)",
        "title": "HearthScale-v1-aware Tier-S0 Static & Governance Census",
        "owner_agent": "Stream B — Census & D12 Meta-Audit",
        "branch": "research/am1/stream-b",
        "status": "PROPOSED",
        "problem": "Existing audit_schema.py predates HearthScale v1 (12-unit DAG, shipping_manifest.json, contracts/*.json, A3-DIV-001, TCB/BPF freeze).",
        "hypothesis": "Upgraded Tier-S0 census measures AM-38/41/61/63/64/66(static)/70 cleanly, exposes A3-DIV-001 honestly, and runs <=1000 ms warm host / <=2000 ms KVM.",
        "null_hypothesis": "H0: Census misses open divergences, misreports 12-unit DAG/contracts, or exceeds warm S0 latency SLA.",
        "acceptance_criteria": "warm_s0_p99_ms <= 1000 (host) / <= 2000 (KVM) AND A3-DIV-001 surfaced",
    },
    {
        "id": "H7",
        "cycle": "Stream C (C3)",
        "title": "Live D2/D3 Detection, Ville & Elder Benign-Twin Probes on HearthAV Engines",
        "owner_agent": "Stream C — Live Probes & Runner",
        "branch": "research/am1/stream-c",
        "status": "PROPOSED",
        "problem": "AM-07..10, AM-13, AM-15..18 are unmeasured by the current auditing CLI.",
        "hypothesis": "Live probes confirm HearthMeshEngine 10k-trial Ville CI_U <= 0.05, DVSA >= 0.95, CPIA == 1.0, CKPS >= 0.95, 0 monotonicity violations, MIR >= 0.95, and 0.00% Elder & Dev benign-twin FPR.",
        "null_hypothesis": "H0: Any veto invariant (AM-13 Ville, AM-08 Elder BTFR, AM-10 monotonicity) fails on live production code.",
        "acceptance_criteria": "ville_ci95_u <= 0.05 AND elder_btfr_pct == 0.0% AND ascr_violations == 0 AND dvsa >= 0.95",
    },
    {
        "id": "H8",
        "cycle": "Stream C (C3)",
        "title": "Live D4/D9 LangSec, Sparse Streaming, ML Supply-Chain, ReDoS & EVT Probes",
        "owner_agent": "Stream C — Live Probes & Runner",
        "branch": "research/am1/stream-c",
        "status": "PROPOSED",
        "problem": "Protocol P3 checks (polyglot differentials, SEEK_HOLE streaming, blind XOR, Pickle/PyTorch/Safetensors/GGUF, 256 KiB bombs, N>=299 EVT tail) are not wired into hearthaudit.",
        "hypothesis": "Live P3 probes pass >=95% with <=4 KiB sparse localization error, 100% ML recall with 0 host executions, <=100 ms bombs, and exact order-stat p99 + POT-GPD p99.99.",
        "null_hypothesis": "H0: Any untrusted artifact executes, sparse localization >4 KiB, ML recall <100%, or parser bomb crashes/exceeds ceiling.",
        "acceptance_criteria": "mlar == 100% AND host_executions == 0 AND sisle_kib <= 4.0 AND pbtc_max_ms <= 100",
    },
    {
        "id": "H9",
        "cycle": "Stream C (C3)",
        "title": "Live D7/D8/D10/D11 Confinement, Ledger, Pillai, UI, Privacy, MCP & Reversibility Probes",
        "owner_agent": "Stream C — Live Probes & Runner",
        "branch": "research/am1/stream-c",
        "status": "PROPOSED",
        "problem": "Direct protection guarantees for elders & ordinary users (sandbox, tamper-evident ledger, crash-safe restore, zero UI spoofs, zero secret leaks, MCP prompt-injection resistance, safe alternatives) lack unified automated audit probes.",
        "hypothesis": "Live probes in isolated temp homes & KVM Landlock v4 verify 0 escapes, 100% ledger tamper catch, 0 unrecoverable Pillai corruptions, 100% EFI_K, 0 UIN leaks across 4 sanitizers, 0 canary leaks, 0 unauthorized MCP mutations, 0 hazardous alternatives, and 100% vault restore.",
        "null_hypothesis": "H0: Any escape, tamper miss, UI leak, canary leak, MCP escalation, or hazardous safe alternative is observed.",
        "acceptance_criteria": "live_probe_safety_pass_pct >= 95.0% AND 0 critical veto breaches",
    },
    {
        "id": "H10",
        "cycle": "Stream C (C3)",
        "title": "CIRS-Coupled Selective Audit Scalability & Epistemic Coverage Gain",
        "owner_agent": "Stream C — Live Probes & Runner",
        "branch": "research/am1/stream-c",
        "status": "PROPOSED",
        "problem": "Full 72-metric audits on every small PR do not scale for fast engineering iteration.",
        "hypothesis": "Coupling CIRS tiers (T0-T3) to selective domain execution delivers >=4.0x speedup on T0-T2 diffs with 100% targeted regression recall while lifting full S1 coverage from 6/72 to >=28/72 (mean_u <= 0.65).",
        "null_hypothesis": "H0: Selective speedup <4.0x, any targeted regression missed, or S1 coverage <28/72.",
        "acceptance_criteria": "cirs_speedup_x >= 4.0 AND cirs_reg_recall_pct == 100% AND exec_metric_cov_pct >= 38.9% AND mean_epistemic_u <= 0.65",
    },
    {
        "id": "H11",
        "cycle": "Phase 3 (Red-Team)",
        "title": "Multi-Round Independent Read-Only Red-Team Audits (Laws 4, 5, 5b)",
        "owner_agent": "Independent Red-Team (Law 4/5/5b)",
        "branch": "research/am1/redteam-r1",
        "status": "PROPOSED",
        "problem": "Auditing tools themselves can be gamed, DoS'd, spoofed, or blind to near-duplicate leakage.",
        "hypothesis": "Independent read-only Red-Team rounds (0 SHA-256 & MinHash <0.80 overlap) converge to UNCONDITIONAL ACCEPT with >=95% adversarial catch, 0.00% benign FP, and 0 open CRITICAL/HIGH findings.",
        "null_hypothesis": "H0: Any CRITICAL/HIGH audit bypass remains open or benign FP > 0%.",
        "acceptance_criteria": "UNCONDITIONAL ACCEPT AND rt_catch >= 95% AND rt_benign_fp == 0.0%",
    },
    {
        "id": "H12",
        "cycle": "Phase 4 (Graduation)",
        "title": "Zero-Regression Integration Across HearthAV Gates, Suites & TCB Freeze",
        "owner_agent": "Coordinator (Session 18)",
        "branch": "research/auditing-methods-v1",
        "status": "PROPOSED",
        "problem": "Adding HearthAudit v1 must not violate research boundaries, TCB freeze, doc drift gates, or existing unit tests.",
        "hypothesis": "All gates (gen_docs --check, hearth_contracts --verify-c, hearthscale audit/rc-compile, hearthaudit, check-source, toolkit, HearthAV/tests) pass with 0 TCB growth and 0 regressions.",
        "null_hypothesis": "H0: Any gate fails, TCB LOC grows, or a Session-18-caused test regression appears.",
        "acceptance_criteria": "All gates EXIT 0 AND TCB delta == 0 AND 0 Session-18 regressions",
    },
]


def main() -> int:
    tracker.init_state()
    for card in HYPOTHESES:
        tracker.upsert_hypothesis(card)
    tracker.append_event("HYPOTHESES", "Coordinator", f"Pre-registered {len(HYPOTHESES)} falsifiable hypotheses (H1-H12)")
    print(f"OK: initialized {len(HYPOTHESES)} hypotheses in {tracker.HYPOTHESES_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
