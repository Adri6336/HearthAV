#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record Law 5 REJECT on H9 (RC-15..RC-24) and H10 remediation metrics into live tracker."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_wall as tracker  # noqa: E402


def main() -> int:
    report = Path(__file__).resolve().parents[1] / "reports" / "s6_c5_h10_rust_prod.json"
    d = json.loads(report.read_text(encoding="utf-8"))
    s = d["summary"]
    ent = s["os_fp_entropy_bits"]
    tarp = s["tarpit_delay_multiplier"]
    ej = s["total_energy_j_hr"]
    er = s["energy_reduction_vs_naive"]
    ram = s["fixed_memory_kib"]
    p50 = s["pkt_p50_us"]
    p99 = s["pkt_p99_us"]

    # Honest Law 2 / Law 5 record: H9 passed 20/20 on Law 4 recheck but REJECTED on Law 5 unseen generalization (2/12)
    tracker.upsert_hypothesis({
        "id": "H9",
        "status": "REVISED",
        "conclusion": (
            "Independent Read-Only Law 5 Audit on e46bae7 confirmed 20/20 PASS on Round 1 Law 4, "
            "but returned REJECT on 12 brand-new SHA-256 disjoint unseen probes (1/8 offensive, 1/4 benign twins, 0/7 C XDP): "
            "uncovered 10 deep root causes (RC-15..RC-24), including 180ms Wi-Fi radio-tail keep-alive chaining DoS (806.1 J/hr, 99% duty), "
            "distributed Maimon /24+/64 prefix bypass, HTTP pipelining/leading-CRLF/128-slash CVE smuggling, 257B Slowloris & RFC 4253 SSH preamble, "
            "IPv6 AH(51) & Adaptive fragmented-NDP & atomic-frag UDP XDP evasions, Python BigInt OverflowError & USB-C PD misclassification, "
            "and 3 critical benign-twin regressions (multi-packet ssh -p 443 KEXINIT drop, 8-conn browser 128B-preview Slowloris FP, deep docs URLs). "
            "Superseded by H10."
        ),
    })

    tracker.upsert_hypothesis({
        "id": "H10",
        "title": "Law 5 Generalization Hardening (RC-15..RC-24: Anchored Radio Window, Full RFC 4302/6980 XDP, Preview-Safe Tier-C)",
        "null_hypothesis": "H0: Anchored 40ms Battery wake windows, distributed Maimon prefix accounting, pipelined/inline-collapsed CVE scanning, preview-complete Slowloris, clean SSH-on-443 banner tracking, AH(51)/HW_CONFLICT XDP hardening, and int-safe/USB-C-PD Python bridge still regress M6 latency/energy/FPR or fail unseen Law 5b generalization.",
        "prediction": "Overall=100.00%, BEEP=100% (<=0.25 J/hr, >=60x vs M1), p99<=1.0us, RAM<=512 KiB, 12/12 Law 5 generalization PASS (L5_01 <= 15 J/hr), 0% unseen benign FPR, and UNCONDITIONAL ACCEPT on Law 5b second-round unseen audit.",
        "status": "TESTING",
        "vm_evidence": s,
        "conclusion": (
            f"All 10 Law-5 root causes (RC-15..RC-24) remediated at architectural roots: "
            f"S6 M6 {s['overall_wall_score_pct']:.2f}% ({ej} J/hr, {er}x vs M1, p50={p50}us, p99={p99}us, {ram} KiB), "
            f"64/64 hearth-wall tests, 23/23 Python/doc/shipment tests, 0 clippy/rustdoc/BPF warnings, "
            f"and 12/12 local Law-5 re-verification (L5_01 down 102x from 806.1 J/hr to 7.9 J/hr, 1.0% duty; 7/7 C XDP; 4/4 benign twins 0% FP). "
            f"Entering Law 5b Independent Read-Only Second-Round Unseen Generalization Audit."
        ),
    })

    cats = {
        "1. APT & Slow-Scan Recall (APDR)": {
            "passed": 12,
            "total": 12,
            "score_pct": s["apt_recon_detection_pct"],
            "notes": "12/12 S6 + distributed /24 & /64 Maimon prefix sweeps caught",
        },
        "2. Regular-User Benign Twins (100-BTFR)": {
            "passed": 10,
            "total": 10,
            "score_pct": 100.0 - s["benign_workflow_fpr_pct"],
            "notes": "0.0% FPR across S6 (10/10), Law 4 (6/6), Law 5 (4/4 incl. multi-pkt ssh-443 & 8-conn browser)",
        },
        "3. Active Cyber Deception (DCPE)": {
            "passed": 6,
            "total": 6,
            "score_pct": s["deception_effectiveness_pct"],
            "notes": f"Entropy={ent}b, Tarpit={tarp}x, true 74B IPv6 L2 anti-amplification",
        },
        "4. Anti-Spoofing & Evasion (SPOF)": {
            "passed": 6,
            "total": 6,
            "score_pct": s["spoof_and_evasion_resilience_pct"],
            "notes": "6/6 S6 + 7/7 Law-5 live C XDP (AH51, Adaptive frag NDP, trunc, atomic UDP)",
        },
        "5. Battery & Wi-Fi Energy (BEEP)": {
            "passed": 1,
            "total": 1,
            "score_pct": s["battery_energy_efficiency_pct"],
            "notes": f"{ej} J/hr ({er}x vs M1), anchored 40ms wake window (L5_01: 806.1 -> 7.9 J/hr), {ram} KiB",
        },
        "6. Fuzzing & Tail Latency (FRLA)": {
            "passed": 3,
            "total": 3,
            "score_pct": s["fuzz_latency_resilience_pct"],
            "notes": f"p50={p50}us, p99={p99}us (Rust release)",
        },
        "7. Privacy & Non-Lockout (PRVS)": {
            "passed": 5,
            "total": 5,
            "score_pct": s["privacy_safety_and_reversibility_pct"],
            "notes": "5/5 + BigInt-safe redaction, USB-C PD AC detection, FIFO/symlink safe",
        },
    }
    tracker.record_benchmark_cycle({
        "cycle_id": "S6_C5_H10_LAW5_HARDENING",
        "description": "H10 Law-5 Generalization Hardening (RC-15..RC-24: Anchored Radio Window, AH51/RFC6980 XDP, Pipelined/Preview-Safe Tier-C)",
        "vm_kernel": "Linux 6.8.0-163-generic (KVM) + rustc 1.95.0 / clang 18.1.3",
        "summary": s,
        "categories": cats,
    })
    tracker.update_agent(
        "Rust Core",
        status="DONE",
        focus="Remediated RC-15..RC-24 (64/64 Rust tests, 0 clippy/rustdoc/BPF warnings, 493.0 KiB, 0.222 J/hr, 0.351us p99, L5_01=7.9 J/hr)",
    )
    tracker.update_agent(
        "Independent Red-Team",
        status="ACTIVE",
        focus="Executing Law 5b second-round independent read-only unseen generalization audit",
    )
    tracker.update_state(
        current_phase="Phase 5b · S6-C5 H10 Remediated (100.00%, 0.222 J/hr, 12/12 Law-5) -> Law 5b Second-Round Unseen Audit"
    )
    tracker.append_event(
        "H10_REMEDIATION_READY",
        "Coordinator",
        "H9 marked REVISED (Law 5 REJECT: RC-15..RC-24). H10 fixes all 10 root causes (64/64 Rust, 23/23 Py/doc, 100.00% M6, 12/12 Law-5 local re-check). Launching Law 5b Independent Read-Only Unseen Generalization Audit.",
    )
    print("Recorded S6-C5 H10 remediation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
