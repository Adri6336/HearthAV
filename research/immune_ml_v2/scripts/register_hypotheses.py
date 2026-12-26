#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register falsifiable Session 4 hypotheses (H1..H7) upfront per Scientific Law 1."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import research_tracker_immune as tracker  # noqa: E402


HYPOTHESES = [
    {
        "id": "H1",
        "cycle": "S4-C0",
        "title": "Stateless Autoencoder & Deception-Only Baseline Deficiency on Temporal/Battery Regimes",
        "owner_agent": "Immune-ML Corpus & Metrics Scientist",
        "branch": "research/imm-ml/corpus-metrics",
        "status": "PROPOSED",
        "problem": (
            "Current HearthAV ML (adaptive.py 12->5->12 stateless autoencoder) processes isolated ticks without "
            "hidden temporal state or dt awareness, and monitor.py only triggers ImmuneEngine after a deception "
            "decoy or 3 cold-real files are already touched."
        ),
        "hypothesis": (
            "Measuring unmodified production adaptive.py + deception-only ImmuneEngine inside the KVM VM on our "
            "8-archetype temporal telemetry & healing benchmark will expose severe gaps: TKCR < 60%, IDTR < 65%, "
            "and HEBG < 50% (high file blast radius before containment)."
        ),
        "null_hypothesis": (
            "H0: The existing stateless autoencoder + deception trap already achieves >= 90% temporal kill-chain "
            "recall, >= 90% irregular-dt invariance, and >= 85% blast-radius reduction, making new temporal ML unnecessary."
        ),
        "acceptance_criteria": (
            "Reproducible, SHA-256 deduplicated corpus (0 overlap between train/eval/test splits), deterministic "
            "KVM VM C0 baseline report covering all 8 metrics (TKCR, BTFR, IDTR, HEBG, BEEP, APDR, FRLA, ZREG)."
        ),
        "mechanism": "Modular synthetic Linux telemetry generator (8 threat archetypes, 8 benign-twin families, 4 dt regimes, 4 poisoning/shift regimes) + real KVM ImmuneEngine healing harness.",
    },
    {
        "id": "H2",
        "cycle": "S4-C1",
        "title": "Dense ODE-Solved Liquid Time-Constant Network (Hasani et al., AAAI 2021)",
        "owner_agent": "Continuous-Time & Edge-ML Architect",
        "branch": "research/imm-ml/ml-architectures",
        "status": "PROPOSED",
        "problem": (
            "Stateless autoencoders miss multi-step low-and-slow Linux kill chains and degrade when laptop "
            "battery economy mode alters polling dt (3s -> 6-15s -> 60-600s suspend gaps)."
        ),
        "hypothesis": (
            "A 16-neuron Dense LTC trained with BPTT and solved with Hasani et al.'s 6-step Fused ODE Solver "
            "will achieve TKCR >= 92%, IDTR >= 92%, bounded hidden states (Theorem 2), AND meet the laptop "
            "battery efficiency gate (BEEP >= 90%, cpu_duty_pct <= 0.25%)."
        ),
        "null_hypothesis": (
            "H0: While Dense ODE-LTC improves temporal recall and irregular-dt robustness over M0, its L=6 "
            "solver unfolding steps per tick (O(L*T)) executed densely on quiescent processes will violate the "
            "BEEP >= 90% battery energy and p99 latency gates (falsifying Dense LTC as a direct laptop deployment)."
        ),
        "acceptance_criteria": "TKCR >= 92.0%, BTFR <= 2.0%, IDTR >= 92.0%, BEEP >= 90.0%, infer_p99_us <= 500 us.",
        "mechanism": "Exact Fused ODE Solver from Algorithm 1 of Hasani et al. (AAAI 2021): x(t+dt) = (x(t) + dt*f*A) / (1 + dt*(1/tau + f)), L=6 substeps.",
    },
    {
        "id": "H3",
        "cycle": "S4-C1",
        "title": "Head-to-Head Edge ML Ablation: OnlineHD, minGRU, minGRU-CT, and Dense CfC",
        "owner_agent": "Continuous-Time & Edge-ML Architect",
        "branch": "research/imm-ml/ml-architectures",
        "status": "PROPOSED",
        "problem": (
            "Multiple modern low-power paradigms (OnlineHD, minGRU, minGRU-CT, CfC) claim superior speed/energy "
            "over ODE-based LTCs, but their real Pareto frontier on irregular-dt endpoint kill chains is unmeasured."
        ),
        "hypothesis": (
            "Closed-Form Continuous-Time (CfC, Hasani et al., Nature Machine Intelligence 2022) and continuous-time "
            "minGRU-CT (adapted from Feng et al., 2024) will dominate discrete minGRU and non-temporal OnlineHD on "
            "IDTR (>= 92%) while cutting architectural energy >= 5x vs Dense ODE-LTC."
        ),
        "null_hypothesis": (
            "H0: Non-recurrent OnlineHD or discrete minGRU matches CfC on irregular-dt invariance (within 2% IDTR), "
            "or CfC fails to match ODE-LTC temporal recall on slow-burn kill chains."
        ),
        "acceptance_criteria": (
            "Controlled 8-model head-to-head table on identical splits with Horowitz (2014) energy accounting, "
            "KVM CPU duty cycle, TKCR, BTFR, and IDTR; winning closed-form continuous family >= 5x lower energy than ODE-LTC."
        ),
        "mechanism": "Unified PyTorch/NumPy training + pure-Python stdlib evaluation harness comparing M0..M6 under identical 16-feature streams and random seeds.",
    },
    {
        "id": "H4",
        "cycle": "S4-C2",
        "title": "Sparse Event-Driven Quantized Delta-LIF-NCP-CfC Architecture",
        "owner_agent": "Continuous-Time & Edge-ML Architect",
        "branch": "research/imm-ml/ml-architectures",
        "status": "PROPOSED",
        "problem": (
            "Even fast closed-form CfC runs dense FP32 matrix multiplies on 100% of ticks, wasting battery on "
            "94% quiescent desktop processes and risking DRAM spillover if parameter footprints grow."
        ),
        "hypothesis": (
            "Combining 70%-sparse C. elegans NCP wiring (Lechner et al. 2020) + CfC closed-form dt dynamics "
            "(Hasani et al. 2022) + Delta-LIF event-driven quiescent skipping (Neil et al. 2017) + INT8/ternary "
            "L1d-resident weights (< 8 KiB, Ma et al. 2024; Horowitz 2014) will simultaneously achieve "
            "TKCR >= 96%, BTFR <= 1.0%, IDTR >= 95%, BEEP >= 92% (>= 80% idle skip), and pure-Python p99 <= 500 us."
        ),
        "null_hypothesis": (
            "H0: Aggressive 70% sparsity, INT8/ternary quantization, or Delta-LIF skipping degrades slow-trickle "
            "ransomware recall (TKCR < 96%) or increases benign-twin FPR (> 1.0%)."
        ),
        "acceptance_criteria": (
            "TKCR >= 96.0%, BTFR <= 1.0%, IDTR >= 95.0%, BEEP >= 92.0%, wakeup_skip_pct >= 80.0%, "
            "model_bytes <= 16384, infer_p99_us <= 500 us in KVM VM, zero third-party deps."
        ),
        "mechanism": "Zero-dependency Layer-1/2 module hearth_immune_ml.py with sparse CSR-like NCP topology, quantized fixed-point/INT8 weights, and leaky-integrate-and-fire delta event gate.",
    },
    {
        "id": "H5",
        "cycle": "S4-C3",
        "title": "Anchor-Bounded Conformal PID + Anytime-Valid e-Process Closed-Loop Healing Bridge",
        "owner_agent": "HearthImmune Closed-Loop Integration Engineer",
        "branch": "research/imm-ml/immune-fusion",
        "status": "PROPOSED",
        "problem": (
            "Raw anomaly scores lack finite-sample FPR guarantees under benign workload regime shifts, are "
            "vulnerable to boiling-frog online threshold poisoning, and are not wired to trigger HearthImmune's "
            "graduated M1 throttle / M2 stasis before ransomware or exfiltration completes."
        ),
        "hypothesis": (
            "Integrating Anchor-Bounded Conformal PID calibration (Angelopoulos et al. 2023; Gibbs & Candes 2024) "
            "+ Safe Anytime-Valid e-Process accumulation (Ramdas et al. 2023) + HMAC-anchored W2-7 freeze/rollback "
            "into ImmuneEngine will achieve APDR >= 95%, HEBG >= 90% (>= 80% ransomware blast-radius reduction), "
            "0.0% FCR, 100% undo fidelity, 0 E_sys lockouts, and 100% ZREG."
        ),
        "null_hypothesis": (
            "H0: Conformal PID adaptation allows boiling-frog attackers to inflate alert thresholds, OR early "
            "M1/M2 ML triggers cause false containments on benign twins (BTFR > 1.0%) or regress existing immune tests."
        ),
        "acceptance_criteria": (
            "APDR >= 95.0%, HEBG >= 90.0%, blast_reduction_pct >= 80.0%, BTFR <= 1.0%, FCR = 0.0%, "
            "FRLA = 100.0%, ZREG = 100.0% (gen_docs.py --check EXIT 0 + all immune/monitoring tests PASS)."
        ),
        "mechanism": "Wire LiquidImmuneSentinel into ImmuneEngine.assess_telemetry() & monitor/behavior interface with strict non-M3 escalation invariant (ML alone may trigger M1/M2; M3/M4 still requires corroboration/canary).",
    },
    {
        "id": "H6",
        "cycle": "S4-C4",
        "title": "Independent Read-Only Red-Team Adversarial Wargame (Law 4)",
        "owner_agent": "Independent Red-Team Reviewer",
        "branch": "research/imm-ml/redteam",
        "status": "PROPOSED",
        "problem": (
            "Self-evaluation by the engineering author risks blind spots against adaptive adversaries targeting "
            "Delta-LIF wake thresholds, suspend-gap decay, PID calibration drift, and wakeup-storm battery DoS."
        ),
        "hypothesis": (
            "An independent read-only Red-Team Reviewer authoring SHA-256 disjoint unseen attack probes will "
            "probe all 6 novel attack surfaces and either uncover concrete evasive gaps (REVISE/REJECT) or confirm "
            "defense resilience (ACCEPT)."
        ),
        "null_hypothesis": "H0: Red-Team discovers zero exploitable bypasses, poisoning drifts, or battery-DoS vectors.",
        "acceptance_criteria": "0 SHA-256 overlap with dev corpus; explicit KVM-verified ACCEPT/REVISE/REJECT verdict.",
        "mechanism": "Independent read-only subagent probing Delta-deadzone sub-threshold trickle, suspend-gap state amnesia, PID poisoning, benign-twin mimicry, wakeup-flood energy DoS, and checkpoint/fuzz tamper.",
    },
    {
        "id": "H7",
        "cycle": "S4-C5",
        "title": "Blue-Team Root-Cause Hardening & Law 5 Unseen Generalization Audit",
        "owner_agent": "Blue-Team Hardening Engineer",
        "branch": "research/imm-ml/blue-hardening",
        "status": "PROPOSED",
        "problem": "Any bypasses or battery/calibration defects uncovered by H6 must be remediated at root cause without overfitting.",
        "hypothesis": (
            "Root-cause hardening of Delta-LIF cumulative drift tracking, multi-timescale liquid retention, "
            "rate-limited energy guardrails, and Conformal PID bounds will clear 100% of H6 Wargame probes AND "
            "100% of 12 brand-new unseen Law 5 generalization probes while maintaining all 8 metrics green."
        ),
        "null_hypothesis": "H0: Fixes overfit H6 probes and fail unseen Law 5 generalization variants or regress BEEP/BTFR.",
        "acceptance_criteria": "Unconditional Red-Team Law 5 ACCEPT on H6 + 12 unseen generalization probes, 0 regressions, gen_docs.py --check EXIT 0.",
        "mechanism": "Architectural root-cause fixes in HearthAV/src/immune/ verified inside ephemeral air-gapped KVM VM.",
    },
]


def main() -> int:
    for hyp in HYPOTHESES:
        tracker.upsert_hypothesis(hyp)
    tracker.append_event(
        "HYPOTHESES_REGISTERED",
        "Coordinator",
        f"Registered {len(HYPOTHESES)} falsifiable Session 4 hypotheses (H1..H7) with explicit H0 null hypotheses per Law 1.",
    )
    print(f"Registered {len(HYPOTHESES)} hypotheses in {tracker.HYPOTHESES_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
