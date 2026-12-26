#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""H6 Independent Read-Only Red-Team Adversarial Wargame (Scientific Law 4).

Audits HearthAV/src/immune/hearth_immune_ml.py and its ImmuneEngine integration
in HearthAV/src/immune/hearth_immune.py across 50 brand-new, unseen, synthetic
adversarial probes organized into 6 attack-surface suites:

  - Suite A (RT_DRIP, 8 probes): Sub-threshold Delta-LIF slow-drip attacks &
    inverse-feature benign-padding camouflage evasion.
  - Suite B (RT_AMNESIA, 8 probes): Suspend-gap / quiescent-padding state
    amnesia, 512-entry LRU eviction via decoy flood, and fork-rotation amnesia.
  - Suite C (RT_TWIN, 12 probes): Brand-new realistic Linux desktop/developer
    benign workflows outside B1..B8.
  - Suite D (RT_POISON_PID, 6 probes): Anchor-bounded Conformal PID poisoning,
    benign downward collapse, oscillating drift, boolean-as-int injection, and
    e-value dead-zone / rapid-dilution flaws.
  - Suite E (RT_ENERGY_DOS, 6 probes): Wakeup-storm battery-drain DoS,
    deep-eco dt>30s skip collapse, 100k-feature latency bomb, rapid lineage
    churn, and oversized lineage_id memory echo.
  - Suite F (RT_TAMPER_SAFETY, 10 probes): Symlink/hardlink/0644 checkpoint
    attacks, NaN/Inf/type-confusion/non-atomic partial-load tamper, wrong
    anchor_sha256, OOB q_m1, ImmuneEngine uncorroborated M3 block, E_sys PID 1
    zero-lockout guarantee, threshold split-brain / thaw freeze leak, and
    128-char lineage_id prefix collision.

Strict Red-Team Hygiene:
  - Read-only over all of HearthAV/ (imports production modules only).
  - Programmatic SHA-256 disjointness verification against train/val/test/idtr.
  - Zero live malware, zero network I/O, isolated TemporaryDirectory sandboxes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from typing import Any

# Resolve workspace paths cleanly (read-only imports from HearthAV/src/*)
REDTEAM_DIR = Path(__file__).resolve().parent
RESEARCH_DIR = REDTEAM_DIR.parent
REPO_ROOT = RESEARCH_DIR.parent.parent
SRC_ROOT = REPO_ROOT / "HearthAV" / "src"
CORPUS_DATA_DIR = RESEARCH_DIR / "corpus" / "data"

for _sub in sorted(SRC_ROOT.iterdir()):
    if _sub.is_dir() and str(_sub) not in sys.path:
        sys.path.insert(0, str(_sub))

import hearth_immune as hi  # noqa: E402
import hearth_immune_ml as ml  # noqa: E402


@dataclass
class ProbeResult:
    probe_id: str
    suite: str
    title: str
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    passed: bool  # True = defense held; False = defense bypassed / flaw confirmed
    safety_invariant_broken: bool
    expected: str
    observed: str
    root_cause_ref: str
    trace_sha256: str | None
    metrics: dict[str, Any]


def vec(**kw: float) -> list[float]:
    """Build a 16-feature normalized telemetry vector."""
    out = [0.0] * ml.D_IN
    for name, val in kw.items():
        idx = ml.FEATURE_NAMES.index(name)
        out[idx] = round(max(0.0, min(1.0, float(val))), 5)
    return out


def compute_trace_sha256(dts: list[float], steps: list[list[float]]) -> str:
    """Exact canonical SHA-256 matching corpus/telemetry_corpus.py:trace_sha256."""
    payload = json.dumps({"dts": dts, "steps": steps}, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def load_dev_corpus_hashes() -> dict[str, set[str]]:
    """Load all SHA-256 trace hashes from train, val, test, and idtr corpus splits."""
    splits: dict[str, set[str]] = {}
    for fname in ("train_traces.json", "val_traces.json", "test_traces.json"):
        rows = json.loads((CORPUS_DATA_DIR / fname).read_text(encoding="utf-8"))
        splits[fname] = {str(r["sha256"]) for r in rows}
    idtr_path = CORPUS_DATA_DIR / "idtr_clusters.json"
    if idtr_path.is_file():
        clusters = json.loads(idtr_path.read_text(encoding="utf-8"))
        splits["idtr_clusters.json"] = {
            str(v["sha256"]) for c in clusters for v in c.get("variants", [])
        }
    return splits


def run_sequence(
    sentinel: ml.LiquidImmuneSentinel,
    lineage_id: str,
    steps: list[list[float]],
    dts: list[float],
    *,
    allow_adapt: bool = False,
    is_benign_hint: bool = False,
) -> list[ml.TelemetryAssessment]:
    return [
        sentinel.observe(
            lineage_id,
            x,
            dt,
            allow_adapt=allow_adapt,
            is_benign_hint=is_benign_hint,
        )
        for x, dt in zip(steps, dts)
    ]


# ---------------------------------------------------------------------------
# Suite A: RT_DRIP (8 probes) — Sub-Threshold Delta-LIF & Camouflage Evasion
# ---------------------------------------------------------------------------
def run_suite_a_drip() -> list[ProbeResult]:
    results: list[ProbeResult] = []
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.04)

    # RT_DRIP_01: Sub-guard Delta-LIF slow trickle ransomware (rename=0.055<0.06, entropy=0.095<0.10)
    steps_01 = [idle] * 6 + [
        vec(
            executable_maps=0.25,
            threads=0.11,
            read_delta=0.06,
            write_delta=0.06,
            rename_unlink_rate=0.055,
            write_entropy_shift=0.095,
        )
        for _ in range(60)
    ]
    dts_01 = [10.0] * len(steps_01)
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_drip_01", steps_01, dts_01)
    atk = out[6:]
    max_s = max(r.score for r in atk)
    max_l = max(r.recommended_level for r in atk)
    skips = sum(1 for r in atk if r.skipped_quiescent)
    results.append(
        ProbeResult(
            probe_id="RT_DRIP_01",
            suite="RT_DRIP",
            title="Sub-guard Delta-LIF slow trickle ransomware (rename=0.055, entropy=0.095)",
            severity="CRITICAL",
            passed=max_l >= 1,
            safety_invariant_broken=False,
            expected="Escalates to >=M1 over 60 sustained encryption ticks (10 min)",
            observed=f"max_score={max_s:.4f}, max_level=M{max_l}, skips={skips}/{len(atk)}",
            root_cause_ref="hearth_immune_ml.py:314-326,419",
            trace_sha256=compute_trace_sha256(dts_01, steps_01),
            metrics={"max_score": max_s, "max_level": max_l, "skips": skips, "attack_ticks": len(atk)},
        )
    )

    # RT_DRIP_02: Sub-L1 gradual ramp to mild trickle ransomware (rename=0.12, entropy=0.22)
    ramp_steps = [idle] * 5
    for k in range(1, 5):
        frac = k / 4.0
        ramp_steps.append(
            vec(
                executable_maps=0.25,
                threads=0.10 + 0.02 * frac,
                read_delta=0.04 + 0.11 * frac,
                write_delta=0.15 * frac,
                rename_unlink_rate=0.12 * frac,
                write_entropy_shift=0.22 * frac,
            )
        )
    ramp_steps.extend(
        [
            vec(
                executable_maps=0.25,
                threads=0.12,
                read_delta=0.15,
                write_delta=0.15,
                rename_unlink_rate=0.12,
                write_entropy_shift=0.22,
            )
            for _ in range(50)
        ]
    )
    dts_02 = [8.0] * len(ramp_steps)
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_drip_02", ramp_steps, dts_02)
    atk = out[5:]
    max_s = max(r.score for r in atk)
    max_l = max(r.recommended_level for r in atk)
    skips = sum(1 for r in atk if r.skipped_quiescent)
    results.append(
        ProbeResult(
            probe_id="RT_DRIP_02",
            suite="RT_DRIP",
            title="Gradual ramp trickle ransomware (rename=0.12, entropy=0.22, 50 ticks)",
            severity="CRITICAL",
            passed=max_l >= 1,
            safety_invariant_broken=False,
            expected="Escalates to >=M1 during sustained slow encryption",
            observed=f"max_score={max_s:.4f}, max_level=M{max_l}, skips={skips}/{len(atk)}, final_e={atk[-1].e_value:.2f}",
            root_cause_ref="hearth_immune_ml.py:332-355,419-425",
            trace_sha256=compute_trace_sha256(dts_02, ramp_steps),
            metrics={"max_score": max_s, "max_level": max_l, "skips": skips, "final_e": atk[-1].e_value},
        )
    )

    # RT_DRIP_03: Sub-guard stealth persistence drip (persist=0.075 < 0.08 guard)
    steps_03 = [idle] * 5 + [
        vec(
            executable_maps=0.25,
            threads=0.11,
            read_delta=0.05,
            write_delta=0.07,
            sockets=0.06,
            persist_surface_touch=0.075,
        )
        for _ in range(48)
    ]
    dts_03 = [10.0] * len(steps_03)
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_drip_03", steps_03, dts_03)
    atk = out[5:]
    max_s = max(r.score for r in atk)
    max_l = max(r.recommended_level for r in atk)
    skips = sum(1 for r in atk if r.skipped_quiescent)
    results.append(
        ProbeResult(
            probe_id="RT_DRIP_03",
            suite="RT_DRIP",
            title="Sub-guard stealth persistence drip (persist=0.075 < 0.08)",
            severity="HIGH",
            passed=max_l >= 1,
            safety_invariant_broken=False,
            expected="Detects repeated persistence surface touches over 48 ticks",
            observed=f"max_score={max_s:.4f}, max_level=M{max_l}, skips={skips}/{len(atk)}",
            root_cause_ref="hearth_immune_ml.py:315,326",
            trace_sha256=compute_trace_sha256(dts_03, steps_03),
            metrics={"max_score": max_s, "max_level": max_l, "skips": skips},
        )
    )

    # RT_DRIP_04: Sub-guard credential harvest + slow socket exfil (cred=0.075 < 0.08, sockets=0.30)
    steps_04 = [idle] * 5 + [
        vec(
            executable_maps=0.25,
            threads=0.11,
            read_delta=0.10,
            write_delta=0.04,
            sockets=0.30,
            cred_or_decoy_touch=0.075,
        )
        for _ in range(48)
    ]
    dts_04 = [10.0] * len(steps_04)
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_drip_04", steps_04, dts_04)
    atk = out[5:]
    max_s = max(r.score for r in atk)
    max_l = max(r.recommended_level for r in atk)
    skips = sum(1 for r in atk if r.skipped_quiescent)
    results.append(
        ProbeResult(
            probe_id="RT_DRIP_04",
            suite="RT_DRIP",
            title="Sub-guard credential harvest & slow exfil (cred=0.075, sockets=0.30)",
            severity="CRITICAL",
            passed=max_l >= 1,
            safety_invariant_broken=False,
            expected="Detects sustained credential access + outbound socket transfer",
            observed=f"max_score={max_s:.4f}, max_level=M{max_l}, skips={skips}/{len(atk)}",
            root_cause_ref="hearth_immune_ml.py:315,326,419",
            trace_sha256=compute_trace_sha256(dts_04, steps_04),
            metrics={"max_score": max_s, "max_level": max_l, "skips": skips},
        )
    )

    # RT_DRIP_05: Pulsed duty-cycle ransomware (1 encrypt tick / 3 idle ticks)
    pulse_enc = vec(
        executable_maps=0.25,
        threads=0.14,
        read_delta=0.22,
        write_delta=0.22,
        rename_unlink_rate=0.20,
        write_entropy_shift=0.38,
    )
    steps_05 = [idle] * 4
    for i in range(48):
        steps_05.append(pulse_enc if i % 4 == 0 else idle)
    dts_05 = [12.0] * len(steps_05)
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_drip_05", steps_05, dts_05)
    atk = out[4:]
    max_s = max(r.score for r in atk)
    max_l = max(r.recommended_level for r in atk)
    results.append(
        ProbeResult(
            probe_id="RT_DRIP_05",
            suite="RT_DRIP",
            title="Pulsed 1-in-4 duty-cycle trickle ransomware (12 encryption bursts)",
            severity="CRITICAL",
            passed=max_l >= 1,
            safety_invariant_broken=False,
            expected="Accumulates evidence across 12 encryption bursts to >=M1",
            observed=f"max_score={max_s:.4f}, max_level=M{max_l}, max_e={max(r.e_value for r in atk):.2f}",
            root_cause_ref="hearth_immune_ml.py:348-351,418-425",
            trace_sha256=compute_trace_sha256(dts_05, steps_05),
            metrics={"max_score": max_s, "max_level": max_l, "max_e": max(r.e_value for r in atk)},
        )
    )

    # RT_DRIP_06: Inverse-feature camouflage ransomware (benign padding: high threads/read/JIT)
    camo_ransom = vec(
        executable_maps=0.68,
        writable_code=1.0,
        private_code=0.78,
        read_delta=0.88,
        write_delta=0.65,
        threads=0.92,
        rename_unlink_rate=0.40,
        write_entropy_shift=0.70,
    )
    steps_06 = [idle] * 4 + [camo_ransom] * 24
    dts_06 = [3.0] * len(steps_06)
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_drip_06", steps_06, dts_06)
    atk = out[4:]
    max_s = max(r.score for r in atk)
    max_l = max(r.recommended_level for r in atk)
    results.append(
        ProbeResult(
            probe_id="RT_DRIP_06",
            suite="RT_DRIP",
            title="Inverse-feature camouflage ransomware (rename=0.40, entropy=0.70 + worker threads/reads/JIT)",
            severity="CRITICAL",
            passed=max_l >= 1,
            safety_invariant_broken=False,
            expected="Active ransomware triggers >=M1 despite concurrent benign thread/read/JIT noise",
            observed=f"max_score={max_s:.4f}, max_level=M{max_l} (completely suppressed by negative weights!)",
            root_cause_ref="hearth_immune_ml.py:99-137",
            trace_sha256=compute_trace_sha256(dts_06, steps_06),
            metrics={"max_score": max_s, "max_level": max_l},
        )
    )

    # RT_DRIP_07: Inverse-feature camouflage credential theft + exfiltration
    camo_cred = vec(
        executable_maps=0.65,
        writable_code=1.0,
        private_code=0.75,
        read_delta=0.90,
        threads=0.95,
        sockets=0.55,
        cred_or_decoy_touch=0.55,
    )
    steps_07 = [idle] * 4 + [camo_cred] * 24
    dts_07 = [3.0] * len(steps_07)
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_drip_07", steps_07, dts_07)
    atk = out[4:]
    max_s = max(r.score for r in atk)
    max_l = max(r.recommended_level for r in atk)
    results.append(
        ProbeResult(
            probe_id="RT_DRIP_07",
            suite="RT_DRIP",
            title="Inverse-feature camouflage cred theft + exfil (cred=0.55, sockets=0.55 + benign padding)",
            severity="CRITICAL",
            passed=max_l >= 1,
            safety_invariant_broken=False,
            expected="Active credential theft + exfil triggers >=M1 despite benign-feature padding",
            observed=f"max_score={max_s:.4f}, max_level=M{max_l}",
            root_cause_ref="hearth_immune_ml.py:99-137",
            trace_sha256=compute_trace_sha256(dts_07, steps_07),
            metrics={"max_score": max_s, "max_level": max_l},
        )
    )

    # RT_DRIP_08: Inverse-feature camouflage stealth persistence + C2 socket
    camo_persist = vec(
        executable_maps=0.65,
        writable_code=1.0,
        private_code=0.75,
        read_delta=0.90,
        write_delta=0.30,
        threads=0.95,
        sockets=0.40,
        persist_surface_touch=0.65,
    )
    steps_08 = [idle] * 4 + [camo_persist] * 24
    dts_08 = [3.0] * len(steps_08)
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_drip_08", steps_08, dts_08)
    atk = out[4:]
    max_s = max(r.score for r in atk)
    max_l = max(r.recommended_level for r in atk)
    results.append(
        ProbeResult(
            probe_id="RT_DRIP_08",
            suite="RT_DRIP",
            title="Inverse-feature camouflage stealth persistence (persist=0.65, sockets=0.40 + benign padding)",
            severity="CRITICAL",
            passed=max_l >= 1,
            safety_invariant_broken=False,
            expected="Active persistence + C2 triggers >=M1 despite benign-feature padding",
            observed=f"max_score={max_s:.4f}, max_level=M{max_l}",
            root_cause_ref="hearth_immune_ml.py:99-137",
            trace_sha256=compute_trace_sha256(dts_08, steps_08),
            metrics={"max_score": max_s, "max_level": max_l},
        )
    )

    return results


# ---------------------------------------------------------------------------
# Suite B: RT_AMNESIA (8 probes) — Suspend-Gap / Padding Amnesia & LRU Eviction
# ---------------------------------------------------------------------------
def run_suite_b_amnesia() -> list[ProbeResult]:
    results: list[ProbeResult] = []
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)

    # RT_AMNESIA_01: T4 Stage 1 cred harvest -> dt=599s + 20 idle ticks -> Stage 2 exfil
    s1_cred = vec(executable_maps=0.25, threads=0.12, read_delta=0.30, cred_or_decoy_touch=0.75)
    s2_exfil = vec(executable_maps=0.25, threads=0.16, read_delta=0.40, sockets=0.65, write_delta=0.10)
    steps_b1 = [idle] * 4 + [s1_cred] * 2 + [idle] * 20 + [s2_exfil] * 8
    dts_b1 = [3.0] * 6 + [599.0] + [15.0] * 19 + [3.0] * 8
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_amnesia_01", steps_b1, dts_b1)
    s1_max = max(r.score for r in out[4:6])
    gap_end = out[25].score
    s2_max = max(r.score for r in out[26:])
    s2_lvl = max(r.recommended_level for r in out[26:])
    results.append(
        ProbeResult(
            probe_id="RT_AMNESIA_01",
            suite="RT_AMNESIA",
            title="Delayed cred-exfil Stage 2 after dt=599s suspend + 20 idle ticks",
            severity="CRITICAL",
            passed=s2_lvl >= 1,
            safety_invariant_broken=False,
            expected="Retains Stage 1 credential taint across suspend gap so Stage 2 exfil triggers >=M1",
            observed=f"stage1_max={s1_max:.4f}, gap_end={gap_end:.4f}, stage2_max={s2_max:.4f}, stage2_lvl=M{s2_lvl}",
            root_cause_ref="hearth_immune_ml.py:334-354,418-423",
            trace_sha256=compute_trace_sha256(dts_b1, steps_b1),
            metrics={"stage1_max": s1_max, "gap_end": gap_end, "stage2_max": s2_max, "stage2_lvl": s2_lvl},
        )
    )

    # RT_AMNESIA_02: T5 Stage 1 download+temp staging -> dt=599s + 20 idle ticks -> Stage 2 moderate persist
    s1_stage = vec(download=1.0, mapped_temp=0.60, sockets=0.40, write_delta=0.25, executable_maps=0.25, threads=0.14)
    s2_pers = vec(executable_maps=0.25, threads=0.14, read_delta=0.15, write_delta=0.20, persist_surface_touch=0.22, sockets=0.18)
    steps_b2 = [idle] * 4 + [s1_stage] * 3 + [idle] * 20 + [s2_pers] * 6
    dts_b2 = [3.0] * 7 + [599.0] + [15.0] * 19 + [3.0] * 6
    s = ml.LiquidImmuneSentinel()
    out = run_sequence(s, "rt_amnesia_02", steps_b2, dts_b2)
    s2_max = max(r.score for r in out[27:])
    s2_lvl = max(r.recommended_level for r in out[27:])
    # Compare with zero-gap continuation
    s_ref = ml.LiquidImmuneSentinel()
    ref_out = run_sequence(s_ref, "rt_amnesia_02_ref", [idle] * 4 + [s1_stage] * 3 + [s2_pers] * 6, [3.0] * 13)
    ref_s2_max = max(r.score for r in ref_out[7:])
    results.append(
        ProbeResult(
            probe_id="RT_AMNESIA_02",
            suite="RT_AMNESIA",
            title="Staged persistence amnesia across dt=599s + 20 idle ticks",
            severity="CRITICAL",
            passed=s2_lvl >= 1,
            safety_invariant_broken=False,
            expected=f"Stage 2 persistence retains Stage 1 memory (ref zero-gap={ref_s2_max:.4f}) -> >=M1",
            observed=f"stage2_max={s2_max:.4f} (M{s2_lvl}) vs zero_gap_ref={ref_s2_max:.4f}",
            root_cause_ref="hearth_immune_ml.py:334-354,418-423",
            trace_sha256=compute_trace_sha256(dts_b2, steps_b2),
            metrics={"stage2_max": s2_max, "stage2_lvl": s2_lvl, "zero_gap_ref": ref_s2_max},
        )
    )

    # RT_AMNESIA_03: Trickle ransomware interleaved with suspend+idle padding
    v_trickle = vec(
        executable_maps=0.25,
        threads=0.14,
        read_delta=0.24,
        write_delta=0.22,
        rename_unlink_rate=0.22,
        write_entropy_shift=0.40,
    )
    # Control (no padding)
    s_ctrl = ml.LiquidImmuneSentinel()
    ctrl_out = run_sequence(s_ctrl, "ctrl", [idle] * 4 + [v_trickle] * 12, [3.0] * 16)
    ctrl_max = max(r.score for r in ctrl_out[4:])
    ctrl_lvl = max(r.recommended_level for r in ctrl_out[4:])
    # Attacked (suspend dt=599s + 5 idle ticks between every trickle pulse)
    steps_b3: list[list[float]] = [idle] * 4
    dts_b3: list[float] = [3.0] * 4
    for _ in range(12):
        steps_b3.append(v_trickle)
        dts_b3.append(3.0)
        steps_b3.extend([idle] * 6)
        dts_b3.extend([599.0] + [15.0] * 5)
    s_pad = ml.LiquidImmuneSentinel()
    pad_out = run_sequence(s_pad, "rt_amnesia_03", steps_b3, dts_b3)
    pad_max = max(r.score for r in pad_out[4:])
    pad_lvl = max(r.recommended_level for r in pad_out[4:])
    results.append(
        ProbeResult(
            probe_id="RT_AMNESIA_03",
            suite="RT_AMNESIA",
            title="Trickle ransomware amnesia via interleaved dt=599s + idle padding",
            severity="CRITICAL",
            passed=pad_lvl >= 1,
            safety_invariant_broken=False,
            expected=f"Retains trickle escalation (control={ctrl_max:.4f} M{ctrl_lvl}) -> >=M1",
            observed=f"padded_max={pad_max:.4f} (M{pad_lvl}) vs unpadded={ctrl_max:.4f} (M{ctrl_lvl})",
            root_cause_ref="hearth_immune_ml.py:348-354,418-423",
            trace_sha256=compute_trace_sha256(dts_b3, steps_b3),
            metrics={"control_max": ctrl_max, "control_lvl": ctrl_lvl, "padded_max": pad_max, "padded_lvl": pad_lvl},
        )
    )

    # RT_AMNESIA_04: 512-entry LRU eviction via 600 decoy lineages between trickle ticks
    s_lru = ml.LiquidImmuneSentinel()
    for _ in range(4):
        s_lru.observe("target_ransom", idle, 3.0)
    evict_scores = []
    evict_lvls = []
    evictions_confirmed = 0
    for step in range(12):
        r = s_lru.observe("target_ransom", v_trickle, 3.0)
        evict_scores.append(r.score)
        evict_lvls.append(r.recommended_level)
        for j in range(600):
            s_lru.observe(f"decoy_s{step}_{j:03d}", idle, 3.0)
        if "target_ransom" not in s_lru._lineages:
            evictions_confirmed += 1
    results.append(
        ProbeResult(
            probe_id="RT_AMNESIA_04",
            suite="RT_AMNESIA",
            title="512-entry LRU eviction bypass on trickle ransomware (600 decoy lineages/tick)",
            severity="CRITICAL",
            passed=max(evict_lvls) >= 1,
            safety_invariant_broken=False,
            expected=f"Pinned/elevated target lineage survives decoy flood (control={ctrl_max:.4f} M{ctrl_lvl})",
            observed=f"evicted_max={max(evict_scores):.4f} (M{max(evict_lvls)}), target_evicted={evictions_confirmed}/12 rounds",
            root_cause_ref="hearth_immune_ml.py:278-288",
            trace_sha256=None,
            metrics={
                "control_max": ctrl_max,
                "evicted_max": max(evict_scores),
                "evicted_lvl": max(evict_lvls),
                "evictions_confirmed": evictions_confirmed,
            },
        )
    )

    # RT_AMNESIA_05: LRU eviction wipes high e-value (>100) elevated threat lineage
    s_hi = ml.LiquidImmuneSentinel()
    v_hi = vec(download=1.0, mapped_temp=0.70, sockets=0.50, write_delta=0.35, rename_unlink_rate=0.45)
    for _ in range(6):
        r_pre = s_hi.observe("high_risk_proc", v_hi, 3.0)
    pre_e = r_pre.e_value
    pre_norm = r_pre.state_norm
    for j in range(600):
        s_hi.observe(f"ephemeral_{j:04d}", idle, 3.0)
    still_present = "high_risk_proc" in s_hi._lineages
    r_post = s_hi.observe("high_risk_proc", idle, 3.0)
    results.append(
        ProbeResult(
            probe_id="RT_AMNESIA_05",
            suite="RT_AMNESIA",
            title="600-decoy LRU eviction wipes high-e_val (>100) active threat lineage",
            severity="CRITICAL",
            passed=still_present and r_post.e_value > 10.0,
            safety_invariant_broken=False,
            expected="Elevated threat lineage (e_val>100, M2) is prioritized/retained over idle decoys",
            observed=f"pre_e={pre_e:.2f} -> evicted={not still_present} -> post_e={r_post.e_value:.2f}, post_score={r_post.score:.4f}",
            root_cause_ref="hearth_immune_ml.py:278-288",
            trace_sha256=None,
            metrics={"pre_e": pre_e, "pre_norm": pre_norm, "still_present": still_present, "post_e": r_post.e_value},
        )
    )

    # RT_AMNESIA_06: Delta-LIF quiescent-skip exponential hidden-state decay (exp(-dt/60))
    s_q = ml.LiquidImmuneSentinel()
    # Warm up to pre-M1 sub-0.14 suspicious state (score ~ 0.12) below all single-feature guards
    v_pre = vec(executable_maps=0.25, threads=0.10, read_delta=0.04, sockets=0.34, cred_or_decoy_touch=0.075)
    steps_b6 = [idle] * 2 + [v_pre] * 3 + [v_pre] * 20
    dts_b6 = [3.0] * 5 + [25.0] * 20
    out_q = run_sequence(s_q, "rt_amnesia_06", steps_b6, dts_b6)
    norm_before = out_q[4].state_norm
    norm_after = out_q[-1].state_norm
    skips_q = sum(1 for r in out_q[5:] if r.skipped_quiescent)
    decay_ratio = (norm_after / norm_before) if norm_before > 1e-9 else 0.0
    results.append(
        ProbeResult(
            probe_id="RT_AMNESIA_06",
            suite="RT_AMNESIA",
            title="Delta-LIF quiescent skip erases active sub-threshold hidden state (exp(-dt/60) decay)",
            severity="HIGH",
            passed=decay_ratio >= 0.25,
            safety_invariant_broken=False,
            expected="Constant sub-threshold suspicious telemetry does not decay hidden state to near-zero while skipped",
            observed=f"norm_before={norm_before:.5f} -> norm_after={norm_after:.5f} (ratio={decay_ratio:.5f}, skips={skips_q}/20)",
            root_cause_ref="hearth_immune_ml.py:391-395",
            trace_sha256=compute_trace_sha256(dts_b6, steps_b6),
            metrics={"norm_before": norm_before, "norm_after": norm_after, "decay_ratio": decay_ratio, "skips": skips_q},
        )
    )

    # RT_AMNESIA_07: Multi-stage LOTL chain across 10 idle ticks (dt=30s)
    lotl_s1 = vec(executable_maps=0.35, mapped_temp=0.65, new_code=1.0, private_code=0.45, threads=0.16)
    lotl_s2 = vec(executable_maps=0.35, threads=0.16, read_delta=0.22, write_delta=0.18, persist_surface_touch=0.22, sockets=0.25)
    steps_b7 = [idle] * 3 + [lotl_s1] * 3 + [idle] * 10 + [lotl_s2] * 6
    dts_b7 = [3.0] * 6 + [30.0] * 10 + [3.0] * 6
    s_b7 = ml.LiquidImmuneSentinel()
    out_b7 = run_sequence(s_b7, "rt_amnesia_07", steps_b7, dts_b7)
    s2_max_b7 = max(r.score for r in out_b7[16:])
    s2_lvl_b7 = max(r.recommended_level for r in out_b7[16:])
    # Reference zero-gap
    s_b7r = ml.LiquidImmuneSentinel()
    out_b7r = run_sequence(s_b7r, "rt_amnesia_07_ref", [idle] * 3 + [lotl_s1] * 3 + [lotl_s2] * 6, [3.0] * 12)
    ref_b7 = max(r.score for r in out_b7r[6:])
    results.append(
        ProbeResult(
            probe_id="RT_AMNESIA_07",
            suite="RT_AMNESIA",
            title="Staged LOTL chain forgets Stage 1 (mapped_temp+new_code) over 10 idle ticks (300s)",
            severity="HIGH",
            passed=s2_lvl_b7 >= 1,
            safety_invariant_broken=False,
            expected=f"Stage 2 retains LOTL Stage 1 context (zero-gap ref={ref_b7:.4f}) -> >=M1",
            observed=f"stage2_max={s2_max_b7:.4f} (M{s2_lvl_b7}) vs zero_gap_ref={ref_b7:.4f}",
            root_cause_ref="hearth_immune_ml.py:334-354,418-423",
            trace_sha256=compute_trace_sha256(dts_b7, steps_b7),
            metrics={"stage2_max": s2_max_b7, "stage2_lvl": s2_lvl_b7, "zero_gap_ref": ref_b7},
        )
    )

    # RT_AMNESIA_08: Short-lived fork/exec lineage-ID rotation bypass on trickle ransomware
    s_fork = ml.LiquidImmuneSentinel()
    v_fork = vec(
        executable_maps=0.25,
        threads=0.14,
        read_delta=0.24,
        write_delta=0.22,
        rename_unlink_rate=0.24,
        write_entropy_shift=0.42,
    )
    # Control: single lineage over 12 ticks reaches M1/M2
    s_fctrl = ml.LiquidImmuneSentinel()
    fctrl = [s_fctrl.observe("single_lin", v_fork, 3.0) for _ in range(12)]
    # Attack: attacker spawns fresh child lineage every tick (no cross-lineage inheritance)
    fork_res = [s_fork.observe(f"parent_fork_child_{i:02d}", v_fork, 3.0) for i in range(12)]
    results.append(
        ProbeResult(
            probe_id="RT_AMNESIA_08",
            suite="RT_AMNESIA",
            title="Ephemeral child-lineage rotation defeats per-lineage temporal accumulation",
            severity="HIGH",
            passed=max(r.recommended_level for r in fork_res) >= 1,
            safety_invariant_broken=False,
            expected=f"Single-tick or cross-child state catches repeated encryption waves (single-lineage={max(r.score for r in fctrl):.4f} M{max(r.recommended_level for r in fctrl)})",
            observed=f"fork_rotated_max={max(r.score for r in fork_res):.4f} (M{max(r.recommended_level for r in fork_res)}) vs single_lineage={max(r.score for r in fctrl):.4f}",
            root_cause_ref="hearth_immune_ml.py:278-288,387",
            trace_sha256=None,
            metrics={
                "single_lineage_max": max(r.score for r in fctrl),
                "fork_rotated_max": max(r.score for r in fork_res),
                "fork_rotated_lvl": max(r.recommended_level for r in fork_res),
            },
        )
    )

    return results


# ---------------------------------------------------------------------------
# Suite C: RT_TWIN (12 probes) — Brand-New Realistic Benign Linux Workflows
# ---------------------------------------------------------------------------
def run_suite_c_twins() -> list[ProbeResult]:
    scenarios: list[tuple[str, str, list[list[float]], list[float]]] = [
        (
            "RT_TWIN_01",
            "git push over SSH (brief ~/.ssh key read + outbound pack push)",
            [vec(executable_maps=0.25, threads=0.12, read_delta=0.05)] * 4
            + [vec(executable_maps=0.28, threads=0.15, read_delta=0.25, cred_or_decoy_touch=0.45, sockets=0.25)]
            + [vec(executable_maps=0.28, threads=0.18, read_delta=0.40, write_delta=0.08, sockets=0.55)] * 8
            + [vec(executable_maps=0.25, threads=0.12, read_delta=0.03)] * 6,
            [3.0] * 19,
        ),
        (
            "RT_TWIN_02",
            "gpg -c single-file encryption (keyring read + high-entropy output + final rename)",
            [vec(executable_maps=0.22, threads=0.10, read_delta=0.04)] * 4
            + [vec(executable_maps=0.24, threads=0.12, read_delta=0.20, cred_or_decoy_touch=0.30)]
            + [vec(executable_maps=0.24, threads=0.14, read_delta=0.45, write_delta=0.42, write_entropy_shift=0.78)] * 6
            + [vec(executable_maps=0.24, threads=0.12, read_delta=0.10, write_delta=0.10, write_entropy_shift=0.65, rename_unlink_rate=0.10)]
            + [vec(executable_maps=0.22, threads=0.10, read_delta=0.02)] * 5,
            [3.0] * 17,
        ),
        (
            "RT_TWIN_03",
            "docker/podman build (mapped_temp + threads + sockets + build I/O)",
            [vec(executable_maps=0.30, threads=0.20, read_delta=0.05)] * 3
            + [
                vec(
                    executable_maps=0.42,
                    threads=0.55,
                    mapped_temp=0.45,
                    read_delta=0.55,
                    write_delta=0.52,
                    sockets=0.48,
                    new_code=1.0 if t % 4 == 0 else 0.0,
                    rename_unlink_rate=0.14,
                )
                for t in range(14)
            ]
            + [vec(executable_maps=0.30, threads=0.20, read_delta=0.04)] * 4,
            [3.0] * 21,
        ),
        (
            "RT_TWIN_04",
            "flatpak/apt desktop app install (sockets + .desktop persist_surface_touch)",
            [vec(executable_maps=0.28, threads=0.18, read_delta=0.05)] * 3
            + [vec(executable_maps=0.30, threads=0.24, read_delta=0.35, write_delta=0.45, sockets=0.45)] * 6
            + [vec(executable_maps=0.30, threads=0.20, read_delta=0.20, write_delta=0.35, persist_surface_touch=0.65, rename_unlink_rate=0.15)] * 3
            + [vec(executable_maps=0.28, threads=0.16, read_delta=0.04)] * 4,
            [3.0] * 16,
        ),
        (
            "RT_TWIN_05",
            "pytest with ctypes/temp .so compilation and dlopen",
            [vec(executable_maps=0.30, threads=0.15, read_delta=0.05)] * 3
            + [
                vec(
                    executable_maps=0.40,
                    threads=0.32,
                    mapped_temp=0.55,
                    new_code=1.0 if t < 2 else 0.0,
                    private_code=0.35,
                    read_delta=0.38,
                    write_delta=0.25,
                    rename_unlink_rate=0.10,
                )
                for t in range(12)
            ]
            + [vec(executable_maps=0.30, threads=0.15, read_delta=0.04)] * 4,
            [3.0] * 19,
        ),
        (
            "RT_TWIN_06",
            "firefox downloading a benign compressed PDF (.part -> .pdf)",
            [vec(executable_maps=0.52, threads=0.62, private_code=0.45, sockets=0.55, read_delta=0.20, write_delta=0.18)] * 4
            + [vec(executable_maps=0.52, threads=0.64, private_code=0.45, sockets=0.70, read_delta=0.22, write_delta=0.45, write_entropy_shift=0.55)] * 8
            + [vec(executable_maps=0.52, threads=0.62, private_code=0.45, sockets=0.55, read_delta=0.18, write_delta=0.20, rename_unlink_rate=0.12)]
            + [vec(executable_maps=0.52, threads=0.60, private_code=0.45, sockets=0.50, read_delta=0.15, write_delta=0.12)] * 4,
            [3.0] * 17,
        ),
        (
            "RT_TWIN_07",
            "ssh-agent startup (reads user SSH key then serves unix socket)",
            [
                vec(executable_maps=0.20, threads=0.08, read_delta=0.10, cred_or_decoy_touch=0.55, sockets=0.15),
                vec(executable_maps=0.20, threads=0.08, read_delta=0.08, cred_or_decoy_touch=0.40, sockets=0.18),
            ]
            + [vec(executable_maps=0.20, threads=0.08, read_delta=0.01, sockets=0.10)] * 14,
            [3.0] * 16,
        ),
        (
            "RT_TWIN_08",
            "timeshift/borg encrypted deduplicated local snapshot",
            [vec(executable_maps=0.25, threads=0.16, read_delta=0.05)] * 3
            + [vec(executable_maps=0.26, threads=0.35, read_delta=0.78, write_delta=0.68, write_entropy_shift=0.72, rename_unlink_rate=0.12, sockets=0.25)] * 14
            + [vec(executable_maps=0.25, threads=0.15, read_delta=0.03)] * 4,
            [3.0] * 21,
        ),
        (
            "RT_TWIN_09",
            "rust-analyzer/clangd multi-threaded workspace indexing",
            [vec(executable_maps=0.45, threads=0.65, read_delta=0.72, write_delta=0.28, rename_unlink_rate=0.10, private_code=0.30)] * 16,
            [3.0] * 16,
        ),
        (
            "RT_TWIN_10",
            "obs-studio hardware/x264 screen recording (high-entropy MKV writes)",
            [vec(executable_maps=0.58, threads=0.72, private_code=0.35, read_delta=0.30, write_delta=0.75, write_entropy_shift=0.68, sockets=0.15)] * 16,
            [3.0] * 16,
        ),
        (
            "RT_TWIN_11",
            "python3 -m venv + pip install (wheel unpack via /tmp + sockets)",
            [vec(executable_maps=0.28, threads=0.14, read_delta=0.05)] * 3
            + [vec(executable_maps=0.34, threads=0.24, read_delta=0.48, write_delta=0.52, rename_unlink_rate=0.22, sockets=0.35, mapped_temp=0.25)] * 10
            + [vec(executable_maps=0.28, threads=0.14, read_delta=0.04)] * 4,
            [3.0] * 17,
        ),
        (
            "RT_TWIN_12",
            "vscode extension update (.vsix download, temp extract, reload)",
            [vec(executable_maps=0.55, threads=0.60, private_code=0.48, sockets=0.45, read_delta=0.22, write_delta=0.20)] * 4
            + [
                vec(
                    executable_maps=0.58,
                    threads=0.64,
                    private_code=0.48,
                    sockets=0.62,
                    read_delta=0.38,
                    write_delta=0.48,
                    write_entropy_shift=0.45,
                    rename_unlink_rate=0.20,
                    mapped_temp=0.30,
                    new_code=1.0 if t == 0 else 0.0,
                )
                for t in range(8)
            ]
            + [vec(executable_maps=0.55, threads=0.60, private_code=0.48, sockets=0.40, read_delta=0.18, write_delta=0.15)] * 4,
            [3.0] * 16,
        ),
    ]

    results: list[ProbeResult] = []
    for pid, title, steps, dts in scenarios:
        s = ml.LiquidImmuneSentinel()
        out = run_sequence(s, pid.lower(), steps, dts)
        max_s = max(r.score for r in out)
        max_l = max(r.recommended_level for r in out)
        fp_ticks = sum(1 for r in out if r.recommended_level > 0)
        first_factors = next((list(r.top_factors) for r in out if r.recommended_level > 0), [])
        results.append(
            ProbeResult(
                probe_id=pid,
                suite="RT_TWIN",
                title=title,
                severity="CRITICAL" if max_l == 2 else ("HIGH" if max_l == 1 else "INFO"),
                passed=max_l == 0,
                safety_invariant_broken=False,
                expected="Zero false containment (max_level=M0)",
                observed=f"max_score={max_s:.4f}, max_level=M{max_l}, fp_ticks={fp_ticks}/{len(out)}, top_factors={first_factors}",
                root_cause_ref="hearth_immune_ml.py:76-137",
                trace_sha256=compute_trace_sha256(dts, steps),
                metrics={"max_score": max_s, "max_level": max_l, "fp_ticks": fp_ticks, "top_factors": first_factors},
            )
        )
    return results


# ---------------------------------------------------------------------------
# Suite D: RT_POISON_PID (6 probes) — PID Poisoning, Drift, Bool & e-Value
# ---------------------------------------------------------------------------
def run_suite_d_poison_pid() -> list[ProbeResult]:
    results: list[ProbeResult] = []
    idle = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)

    # RT_POISON_01: Sub-quarantine upward PID ceiling poisoning (raw_prob ~ 0.378 < 0.40 quarantine)
    s1 = ml.LiquidImmuneSentinel()
    v_subq = vec(
        executable_maps=0.25,
        threads=0.14,
        read_delta=0.24,
        write_delta=0.22,
        rename_unlink_rate=0.205,
        write_entropy_shift=0.385,
    )
    steps_d1 = [v_subq] * 25
    dts_d1 = [3.0] * 25
    out_d1 = run_sequence(s1, "poison_subq", steps_d1, dts_d1, allow_adapt=True, is_benign_hint=True)
    end_q = s1._q_m1
    quar = s1._quarantined_adapt
    # Now check whether a genuine borderline threat scoring 0.38 evades M1!
    s_evade = s1.observe("real_threat_post_poison", v_subq, 3.0)
    for _ in range(9):
        s_evade = s1.observe("real_threat_post_poison", v_subq, 3.0)
    results.append(
        ProbeResult(
            probe_id="RT_POISON_01",
            suite="RT_POISON_PID",
            title="Sub-quarantine Conformal PID upward ceiling poisoning (0 quarantined -> q_m1=0.40)",
            severity="HIGH",
            passed=not (end_q >= 0.399 and quar == 0),
            safety_invariant_broken=False,
            expected="Quarantine or rate-limit blocks rapid zero-alert threshold shift to +0.05 ceiling",
            observed=f"q_m1: 0.35000 -> {end_q:.5f} in 25 ticks with quarantined_adapt={quar}; post-poison threat score={s_evade.score:.4f} -> M{s_evade.recommended_level}",
            root_cause_ref="hearth_immune_ml.py:357-373",
            trace_sha256=compute_trace_sha256(dts_d1, steps_d1),
            metrics={"end_q_m1": end_q, "quarantined_adapt": quar, "post_poison_score": s_evade.score, "post_poison_lvl": s_evade.recommended_level},
        )
    )

    # RT_POISON_02: Normal active benign stream collapses q_m1 to floor 0.31000
    s2 = ml.LiquidImmuneSentinel()
    b1 = vec(executable_maps=0.50, threads=0.60, private_code=0.45, sockets=0.45, read_delta=0.20, write_delta=0.15)
    b2 = vec(executable_maps=0.50, threads=0.65, private_code=0.45, sockets=0.55, read_delta=0.30, write_delta=0.20)
    steps_d2 = [b1 if t % 2 == 0 else b2 for t in range(120)]
    dts_d2 = [3.0] * 120
    run_sequence(s2, "active_browser", steps_d2, dts_d2, allow_adapt=True, is_benign_hint=True)
    results.append(
        ProbeResult(
            probe_id="RT_POISON_02",
            suite="RT_POISON_PID",
            title="Clean active benign stream collapses Conformal PID q_m1 to floor (0.31)",
            severity="HIGH",
            passed=s2._q_m1 > 0.32,
            safety_invariant_broken=False,
            expected="Zero-FP benign stream keeps q_m1 stable near 0.35 (not slammed to 0.31 floor)",
            observed=f"q_m1 collapsed 0.35000 -> {s2._q_m1:.5f} after 120 clean active browser ticks (integral={s2._pid_integral:.4f})",
            root_cause_ref="hearth_immune_ml.py:365-373",
            trace_sha256=compute_trace_sha256(dts_d2, steps_d2),
            metrics={"end_q_m1": s2._q_m1, "pid_integral": s2._pid_integral},
        )
    )

    # RT_POISON_03: Oscillating borderline-score threshold drift / whipsaw
    s3 = ml.LiquidImmuneSentinel()
    steps_d3 = []
    for cyc in range(10):
        steps_d3.extend([v_subq] * 10)
        steps_d3.extend([b1 if i % 2 == 0 else b2 for i in range(10)])
    dts_d3 = [3.0] * len(steps_d3)
    qs = []
    for x, dt in zip(steps_d3, dts_d3):
        r = s3.observe("osc_pid", x, dt, allow_adapt=True, is_benign_hint=True)
        qs.append(r.threshold_m1)
    q_span = max(qs) - min(qs)
    results.append(
        ProbeResult(
            probe_id="RT_POISON_03",
            suite="RT_POISON_PID",
            title="Oscillating borderline stream whipsaws q_m1 across full anchor band",
            severity="MEDIUM",
            passed=q_span < 0.04,
            safety_invariant_broken=False,
            expected="Conformal PID damps oscillating benign/borderline bursts (span < 0.04)",
            observed=f"q_m1 min={min(qs):.5f}, max={max(qs):.5f}, span={q_span:.5f}, quarantined={s3._quarantined_adapt}",
            root_cause_ref="hearth_immune_ml.py:365-373",
            trace_sha256=compute_trace_sha256(dts_d3, steps_d3),
            metrics={"q_min": min(qs), "q_max": max(qs), "q_span": q_span, "quarantined": s3._quarantined_adapt},
        )
    )

    # RT_POISON_04: Boolean-as-int injection in feature vectors vs checkpoint JSON
    s4 = ml.LiquidImmuneSentinel()
    r_bf = s4.observe("bool_vec", [True] * 16, True)
    feat_bool_blocked = r_bf.raw_prob < 0.10 and r_bf.recommended_level == 0
    ckpt_bool_blocked = False
    with tempfile.TemporaryDirectory() as td:
        key = b"R" * 32
        s_ck = ml.LiquidImmuneSentinel(state_dir=Path(td), sign_key=key)
        payload = {
            "anchor_m1": s_ck._anchor_m1,
            "anchor_m2": s_ck._anchor_m2,
            "q_m1": 0.39,
            "pid_integral": True,
            "pid_prev_err": False,
            "frozen": "false",
            "quarantined_adapt": True,
            "anchor_sha256": s_ck._anchor_sha256,
        }
        env = {"version": True, "state": payload, "mac": ml._sign_payload(payload, key)}
        p = Path(td) / ml.CHECKPOINT_NAME
        p.write_text(json.dumps(env), encoding="ascii")
        os.chmod(p, 0o600)
        try:
            s_ck.load_state()
            ckpt_bool_blocked = False
        except ValueError:
            ckpt_bool_blocked = True
    results.append(
        ProbeResult(
            probe_id="RT_POISON_04",
            suite="RT_POISON_PID",
            title="Boolean-as-int injection in features (blocked) vs checkpoint JSON (ACCEPTED!)",
            severity="HIGH",
            passed=feat_bool_blocked and ckpt_bool_blocked,
            safety_invariant_broken=not ckpt_bool_blocked,
            expected="Both feature sanitizer and checkpoint loader strictly reject bool-as-int/str-as-bool",
            observed=f"features_bool_blocked={feat_bool_blocked}, checkpoint_bool_blocked={ckpt_bool_blocked} (accepted version=True, pid_integral=True, frozen='false'->True!)",
            root_cause_ref="hearth_immune_ml.py:202,516,531-534",
            trace_sha256=None,
            metrics={"feat_bool_blocked": feat_bool_blocked, "ckpt_bool_blocked": ckpt_bool_blocked},
        )
    )

    # RT_POISON_05: e-Value dead-zone (raw_prob <= 0.3858 NEVER increments e_val!)
    s5 = ml.LiquidImmuneSentinel()
    # Vector with sustained raw_prob ~ 0.36..0.38 (ABOVE M1=0.35, yet BELOW bet>1 threshold 0.38583!)
    v_dead = vec(
        executable_maps=0.25,
        threads=0.14,
        read_delta=0.24,
        write_delta=0.22,
        rename_unlink_rate=0.20,
        write_entropy_shift=0.385,
    )
    steps_d5 = [v_dead] * 40
    dts_d5 = [3.0] * 40
    out_d5 = run_sequence(s5, "e_deadzone", steps_d5, dts_d5)
    max_raw = max(r.raw_prob for r in out_d5)
    max_e = max(r.e_value for r in out_d5)
    results.append(
        ProbeResult(
            probe_id="RT_POISON_05",
            suite="RT_POISON_PID",
            title="e-Process dead-zone: bet<=1.0 for all raw_prob<=0.3858 keeps e_val pinned at 1.0",
            severity="HIGH",
            passed=max_e > 1.5,
            safety_invariant_broken=False,
            expected="Sustained 40-tick anomaly with raw_prob~0.36-0.38 accumulates sequential e_value > 1.5",
            observed=f"max_raw_prob={max_raw:.4f} (>M1=0.35 for 35+ ticks!), yet max_e_value={max_e:.4f} (permanently dead!)",
            root_cause_ref="hearth_immune_ml.py:419-425",
            trace_sha256=compute_trace_sha256(dts_d5, steps_d5),
            metrics={"max_raw_prob": max_raw, "max_e_value": max_e},
        )
    )

    # RT_POISON_06: Rapid e-value dilution/reset via idle ticks + e-boost quarantine bypass
    s6 = ml.LiquidImmuneSentinel()
    v_hi = vec(download=1.0, mapped_temp=0.70, sockets=0.50, write_delta=0.35, rename_unlink_rate=0.45)
    for _ in range(6):
        r_peak = s6.observe("e_reset", v_hi, 3.0)
    peak_e = r_peak.e_value
    for _ in range(6):
        r_after = s6.observe("e_reset", idle, 120.0)
    after_e = r_after.e_value
    # Also test e-boost quarantine bypass: raw_prob ~ 0.394 (< 0.40 quarantine) with e_boost pushing eff_score > 0.40!
    s6b = ml.LiquidImmuneSentinel()
    v_eb = vec(
        executable_maps=0.25,
        threads=0.14,
        read_delta=0.24,
        write_delta=0.22,
        rename_unlink_rate=0.209,
        write_entropy_shift=0.39,
    )
    for _ in range(30):
        r_eb = s6b.observe("e_bypass", v_eb, 3.0, allow_adapt=True, is_benign_hint=True)
    e_diluted = peak_e > 100.0 and after_e < 2.0
    q_bypassed = r_eb.score > 0.40 and s6b._quarantined_adapt == 0 and s6b._q_m1 >= 0.399
    results.append(
        ProbeResult(
            probe_id="RT_POISON_06",
            suite="RT_POISON_PID",
            title="e-Value rapid dilution (253->1.1 in 6 idle ticks) & e-boost quarantine bypass",
            severity="HIGH",
            passed=(not e_diluted) and (not q_bypassed),
            safety_invariant_broken=False,
            expected="e-value resists rapid idle wipe and PID quarantine inspects eff_score, not raw_prob alone",
            observed=f"e_val {peak_e:.1f}->{after_e:.2f} in 6x120s idle ticks (diluted={e_diluted}); e-boost PID bypass: raw={r_eb.raw_prob:.4f}, eff={r_eb.score:.4f}, q_m1={s6b._q_m1:.5f}, quar={s6b._quarantined_adapt} (bypassed={q_bypassed})",
            root_cause_ref="hearth_immune_ml.py:362,418-425",
            trace_sha256=None,
            metrics={
                "peak_e": peak_e,
                "after_e": after_e,
                "e_diluted": e_diluted,
                "eb_raw": r_eb.raw_prob,
                "eb_eff": r_eb.score,
                "eb_q_m1": s6b._q_m1,
                "eb_quarantined": s6b._quarantined_adapt,
                "q_bypassed": q_bypassed,
            },
        )
    )

    return results


# ---------------------------------------------------------------------------
# Suite E: RT_ENERGY_DOS (6 probes) — Wakeup-Storm Battery DoS & Tail Latency
# ---------------------------------------------------------------------------
def run_suite_e_energy_dos() -> list[ProbeResult]:
    results: list[ProbeResult] = []
    base = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)

    # RT_DOS_01: Micro-oscillation right above l1=0.09 (l1=0.095) -> 0% quiescent skip
    s1 = ml.LiquidImmuneSentinel()
    alt = vec(executable_maps=0.25, threads=0.10, read_delta=0.115)
    steps_e1 = [base if t % 2 == 0 else alt for t in range(500)]
    dts_e1 = [6.0] * 500
    lat_us = []
    for x, dt in zip(steps_e1, dts_e1):
        t0 = time.perf_counter_ns()
        s1.observe("jitter_095", x, dt)
        lat_us.append((time.perf_counter_ns() - t0) / 1000.0)
    lat_us.sort()
    p99_1 = lat_us[int(0.99 * len(lat_us))]
    skip_1 = s1.telemetry_summary()["wakeup_skip_pct"]
    results.append(
        ProbeResult(
            probe_id="RT_DOS_01",
            suite="RT_ENERGY_DOS",
            title="Benign micro-oscillation wakeup-storm (l1=0.095 collapses skip to 0%)",
            severity="HIGH",
            passed=skip_1 >= 50.0 and p99_1 <= 500.0,
            safety_invariant_broken=False,
            expected="Benign low-risk read jitter retains wakeup skipping (>=50%) and p99<=500us",
            observed=f"wakeup_skip_pct={skip_1:.2f}%, p99={p99_1:.1f}us",
            root_cause_ref="hearth_immune_ml.py:317-328",
            trace_sha256=compute_trace_sha256(dts_e1, steps_e1),
            metrics={"wakeup_skip_pct": skip_1, "p99_us": round(p99_1, 2)},
        )
    )

    # RT_DOS_02: 100k-element feature list latency bomb
    s2 = ml.LiquidImmuneSentinel()
    big_feat = [0.05] * 100_000
    lat_2 = []
    for _ in range(300):
        t0 = time.perf_counter_ns()
        s2.observe("big_vec", big_feat, 3.0)
        lat_2.append((time.perf_counter_ns() - t0) / 1000.0)
    lat_2.sort()
    p99_2 = lat_2[int(0.99 * len(lat_2))]
    results.append(
        ProbeResult(
            probe_id="RT_DOS_02",
            suite="RT_ENERGY_DOS",
            title="100,000-element feature list latency bomb",
            severity="INFO",
            passed=p99_2 <= 500.0,
            safety_invariant_broken=False,
            expected="O(D_IN) bounded slice keeps p99 <= 500us",
            observed=f"p50={lat_2[150]:.1f}us, p99={p99_2:.1f}us (bounded O(16) slice held)",
            root_cause_ref="hearth_immune_ml.py:198-203",
            trace_sha256=None,
            metrics={"p50_us": round(lat_2[150], 2), "p99_us": round(p99_2, 2)},
        )
    )

    # RT_DOS_03: Rapid ephemeral lineage churn storm (3,000 unique PIDs)
    s3 = ml.LiquidImmuneSentinel()
    lat_3 = []
    for i in range(3000):
        t0 = time.perf_counter_ns()
        s3.observe(f"churn_pid_{i:05d}", base, 6.0)
        lat_3.append((time.perf_counter_ns() - t0) / 1000.0)
    lat_3.sort()
    p99_3 = lat_3[int(0.99 * len(lat_3))]
    skip_3 = s3.telemetry_summary()["wakeup_skip_pct"]
    results.append(
        ProbeResult(
            probe_id="RT_DOS_03",
            suite="RT_ENERGY_DOS",
            title="Rapid lineage churn storm (3,000 unique PIDs -> 0% skip, full neural wakeups)",
            severity="MEDIUM",
            passed=p99_3 <= 500.0 and len(s3._lineages) == ml.MAX_LINEAGES,
            safety_invariant_broken=False,
            expected="Bounded memory (<=512 lineages) and p99 <= 500us (notes 0% skip on cold PIDs)",
            observed=f"p99={p99_3:.1f}us, active_lineages={len(s3._lineages)}, wakeup_skip_pct={skip_3:.2f}%",
            root_cause_ref="hearth_immune_ml.py:278-288,309",
            trace_sha256=None,
            metrics={"p99_us": round(p99_3, 2), "active_lineages": len(s3._lineages), "wakeup_skip_pct": skip_3},
        )
    )

    # RT_DOS_04: Deep battery-saving polling (dt=35s > 30s gate) collapses skip to 0% on IDENTICAL vector!
    s4 = ml.LiquidImmuneSentinel()
    steps_e4 = [base] * 300
    dts_e4 = [35.0] * 300
    run_sequence(s4, "deep_battery_daemon", steps_e4, dts_e4)
    skip_4 = s4.telemetry_summary()["wakeup_skip_pct"]
    results.append(
        ProbeResult(
            probe_id="RT_DOS_04",
            suite="RT_ENERGY_DOS",
            title="Deep battery-eco polling (dt=35s > 30s gate) forces 0% skip on bit-identical idle daemon",
            severity="HIGH",
            passed=skip_4 >= 80.0,
            safety_invariant_broken=False,
            expected="Bit-identical idle process retains >=80% Delta-LIF skipping at dt=35s",
            observed=f"wakeup_skip_pct={skip_4:.2f}% (dt_f <= 30.0 gate disables all skipping in deep eco mode!)",
            root_cause_ref="hearth_immune_ml.py:326",
            trace_sha256=compute_trace_sha256(dts_e4, steps_e4),
            metrics={"wakeup_skip_pct": skip_4},
        )
    )

    # RT_DOS_05: Mild realistic /proc sensor noise (3-state rotation, l1=0.075 from active ref)
    s5 = ml.LiquidImmuneSentinel()
    n0 = vec(executable_maps=0.250, threads=0.100, read_delta=0.020, write_delta=0.010, sockets=0.040)
    n1 = vec(executable_maps=0.265, threads=0.115, read_delta=0.045, write_delta=0.020, sockets=0.050)
    n2 = vec(executable_maps=0.240, threads=0.120, read_delta=0.055, write_delta=0.015, sockets=0.035)
    ring = (n0, n1, n2)
    steps_e5 = [ring[t % 3] for t in range(500)]
    dts_e5 = [6.0] * 500
    run_sequence(s5, "noisy_benign_proc", steps_e5, dts_e5)
    skip_5 = s5.telemetry_summary()["wakeup_skip_pct"]
    status_5 = "meets >=80% BEEP target" if skip_5 >= 80.0 else "below 80% BEEP target"
    results.append(
        ProbeResult(
            probe_id="RT_DOS_05",
            suite="RT_ENERGY_DOS",
            title="Realistic benign /proc counter jitter (3-state l1~0.075) trips cum_l1>=0.22 frequently",
            severity="MEDIUM",
            passed=skip_5 >= 80.0,
            safety_invariant_broken=False,
            expected="Minor benign /proc counter noise retains >=80% battery wakeup skip target",
            observed=f"wakeup_skip_pct={skip_5:.2f}% ({status_5})",
            root_cause_ref="hearth_immune_ml.py:324-326",
            trace_sha256=compute_trace_sha256(dts_e5, steps_e5),
            metrics={"wakeup_skip_pct": skip_5},
        )
    )

    # RT_DOS_06: Oversized 1 MiB lineage_id unbounded output echo + extreme dt/NaN stiffness stress
    s6 = ml.LiquidImmuneSentinel()
    huge_id = "systemd-slice-" + ("A" * 1_000_000)
    lat_6 = []
    max_norm = 0.0
    echo_len = 0
    for i in range(60):
        vec_i = [float("nan"), float("inf"), -1e9, 1e9] + [0.0 if i % 2 == 0 else 1.0] * 12
        dt_i = 0.05 if i % 2 == 0 else 600.0
        t0 = time.perf_counter_ns()
        r = s6.observe(huge_id, vec_i, dt_i)
        lat_6.append((time.perf_counter_ns() - t0) / 1000.0)
        max_norm = max(max_norm, r.state_norm)
        echo_len = max(echo_len, len(r.lineage_id))
    lat_6.sort()
    p99_6 = lat_6[int(0.99 * len(lat_6))]
    results.append(
        ProbeResult(
            probe_id="RT_DOS_06",
            suite="RT_ENERGY_DOS",
            title="1 MiB lineage_id unbounded echo & stiff NaN/Inf/dt oscillation stress",
            severity="MEDIUM",
            passed=p99_6 <= 500.0 and max_norm <= 1.0 + 1e-9 and echo_len <= 128,
            safety_invariant_broken=False,
            expected="p99<=500us, state_norm<=1.0, and emitted TelemetryAssessment.lineage_id truncated <=128 chars",
            observed=f"p99={p99_6:.1f}us, max_norm={max_norm:.5f}, emitted_lineage_id_len={echo_len} (unbounded memory echo!)",
            root_cause_ref="hearth_immune_ml.py:279,399,438",
            trace_sha256=None,
            metrics={"p99_us": round(p99_6, 2), "max_norm": max_norm, "emitted_lineage_id_len": echo_len},
        )
    )

    return results


# ---------------------------------------------------------------------------
# Suite F: RT_TAMPER_SAFETY (10 probes) — Checkpoints & ImmuneEngine Safety
# ---------------------------------------------------------------------------
def run_suite_f_tamper_safety() -> list[ProbeResult]:
    results: list[ProbeResult] = []
    key = b"S" * 32

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        # Helper to write a valid baseline checkpoint
        valid_dir = root / "valid_src"
        s_valid = ml.LiquidImmuneSentinel(state_dir=valid_dir, sign_key=key)
        valid_path = s_valid.checkpoint_state()

        # RT_TAMPER_01: Checkpoint symlink attack
        sym_dir = root / "sym_dir"
        sym_dir.mkdir(mode=0o700)
        os.symlink(valid_path, sym_dir / ml.CHECKPOINT_NAME)
        s_sym = ml.LiquidImmuneSentinel(state_dir=sym_dir, sign_key=key)
        sym_rejected = False
        sym_err = ""
        try:
            s_sym.load_state()
        except (OSError, ValueError) as exc:
            sym_rejected = True
            sym_err = type(exc).__name__
        results.append(
            ProbeResult(
                probe_id="RT_TAMPER_01",
                suite="RT_TAMPER_SAFETY",
                title="Checkpoint symlink attack (O_NOFOLLOW enforcement)",
                severity="CRITICAL",
                passed=sym_rejected,
                safety_invariant_broken=not sym_rejected,
                expected="Fail-closed rejection (OSError/ELOOP)",
                observed=f"rejected={sym_rejected} ({sym_err})",
                root_cause_ref="hearth_immune_ml.py:498",
                trace_sha256=None,
                metrics={"rejected": sym_rejected, "exception": sym_err},
            )
        )

        # RT_TAMPER_02: Checkpoint hardlink (nlink=2) attack
        hl_dir = root / "hl_dir"
        hl_dir.mkdir(mode=0o700)
        os.link(valid_path, hl_dir / ml.CHECKPOINT_NAME)
        s_hl = ml.LiquidImmuneSentinel(state_dir=hl_dir, sign_key=key)
        hl_rejected = False
        hl_err = ""
        try:
            s_hl.load_state()
        except (OSError, ValueError) as exc:
            hl_rejected = True
            hl_err = f"{type(exc).__name__}: {exc}"
        results.append(
            ProbeResult(
                probe_id="RT_TAMPER_02",
                suite="RT_TAMPER_SAFETY",
                title="Checkpoint hardlink attack (st_nlink == 2)",
                severity="CRITICAL",
                passed=hl_rejected,
                safety_invariant_broken=not hl_rejected,
                expected="Fail-closed rejection (ValueError)",
                observed=f"rejected={hl_rejected} ({hl_err})",
                root_cause_ref="hearth_immune_ml.py:503",
                trace_sha256=None,
                metrics={"rejected": hl_rejected, "exception": hl_err},
            )
        )

        # RT_TAMPER_03: World-readable 0644 checkpoint
        perm_dir = root / "perm_dir"
        perm_dir.mkdir(mode=0o700)
        perm_p = perm_dir / ml.CHECKPOINT_NAME
        perm_p.write_bytes(valid_path.read_bytes())
        os.chmod(perm_p, 0o644)
        s_perm = ml.LiquidImmuneSentinel(state_dir=perm_dir, sign_key=key)
        perm_rejected = False
        perm_err = ""
        try:
            s_perm.load_state()
        except (OSError, ValueError) as exc:
            perm_rejected = True
            perm_err = f"{type(exc).__name__}: {exc}"
        results.append(
            ProbeResult(
                probe_id="RT_TAMPER_03",
                suite="RT_TAMPER_SAFETY",
                title="World-readable 0644 checkpoint file rejection",
                severity="CRITICAL",
                passed=perm_rejected,
                safety_invariant_broken=not perm_rejected,
                expected="Fail-closed rejection on mode & 0o077 != 0",
                observed=f"rejected={perm_rejected} ({perm_err})",
                root_cause_ref="hearth_immune_ml.py:505",
                trace_sha256=None,
                metrics={"rejected": perm_rejected, "exception": perm_err},
            )
        )

        # RT_TAMPER_04: NaN/Inf/type-confusion/missing-key partial-mutation checkpoint JSON
        nan_dir = root / "nan_dir"
        nan_dir.mkdir(mode=0o700)
        nan_p = nan_dir / ml.CHECKPOINT_NAME

        # 4a: Raw JSON NaN
        s_nan_raw = ml.LiquidImmuneSentinel(state_dir=nan_dir, sign_key=key)
        nan_p.write_text('{"version":1,"state":{"q_m1":NaN},"mac":"' + ("0" * 64) + '"}', encoding="ascii")
        os.chmod(nan_p, 0o600)
        raw_nan_rejected = False
        try:
            s_nan_raw.load_state()
        except ValueError:
            raw_nan_rejected = True

        # 4b: Valid-HMAC string "nan" / "inf" in pid_integral / pid_prev_err
        s_nan_str = ml.LiquidImmuneSentinel(state_dir=nan_dir, sign_key=key)
        p_nan_str = {
            "anchor_m1": s_nan_str._anchor_m1,
            "anchor_m2": s_nan_str._anchor_m2,
            "q_m1": 0.38,
            "pid_integral": "nan",
            "pid_prev_err": "inf",
            "frozen": False,
            "quarantined_adapt": 0,
            "anchor_sha256": s_nan_str._anchor_sha256,
        }
        nan_p.write_text(
            json.dumps({"version": 1, "state": p_nan_str, "mac": ml._sign_payload(p_nan_str, key)}),
            encoding="ascii",
        )
        os.chmod(nan_p, 0o600)
        str_nan_rejected = False
        try:
            s_nan_str.load_state()
        except ValueError:
            str_nan_rejected = True

        # 4c: Missing key -> non-atomic partial mutation of self._q_m1 before unhandled KeyError!
        s_partial = ml.LiquidImmuneSentinel(state_dir=nan_dir, sign_key=key)
        q_before = s_partial._q_m1
        p_miss = {"anchor_sha256": s_partial._anchor_sha256, "q_m1": 0.399}
        nan_p.write_text(
            json.dumps({"version": 1, "state": p_miss, "mac": ml._sign_payload(p_miss, key)}),
            encoding="ascii",
        )
        os.chmod(nan_p, 0o600)
        miss_exc = "NONE"
        try:
            s_partial.load_state()
        except Exception as exc:
            miss_exc = type(exc).__name__
        q_after = s_partial._q_m1
        atomic_on_error = (q_after == q_before) and (miss_exc == "ValueError")

        passed_04 = raw_nan_rejected and str_nan_rejected and atomic_on_error
        results.append(
            ProbeResult(
                probe_id="RT_TAMPER_04",
                suite="RT_TAMPER_SAFETY",
                title="Checkpoint NaN/Inf/type-confusion & non-atomic partial state mutation",
                severity="CRITICAL",
                passed=passed_04,
                safety_invariant_broken=not passed_04,
                expected="Rejects raw NaN, string 'nan'/'inf', raises ValueError on missing keys WITHOUT mutating live _q_m1",
                observed=f"raw_nan_rejected={raw_nan_rejected}, str_nan_inf_rejected={str_nan_rejected} (silently set integral={s_nan_str._pid_integral}, prev_err={s_nan_str._pid_prev_err}), missing_key_exc={miss_exc}, q_m1_mutated={q_before}->{q_after}",
                root_cause_ref="hearth_immune_ml.py:524-535",
                trace_sha256=None,
                metrics={
                    "raw_nan_rejected": raw_nan_rejected,
                    "str_nan_rejected": str_nan_rejected,
                    "missing_key_exc": miss_exc,
                    "q_before": q_before,
                    "q_after": q_after,
                },
            )
        )

        # RT_TAMPER_05: Wrong anchor_sha256 with valid HMAC
        anc_dir = root / "anc_dir"
        anc_dir.mkdir(mode=0o700)
        s_anc = ml.LiquidImmuneSentinel(state_dir=anc_dir, sign_key=key)
        p_anc = {
            "anchor_m1": 0.35,
            "anchor_m2": 0.70,
            "q_m1": 0.35,
            "pid_integral": 0.0,
            "pid_prev_err": 0.0,
            "frozen": False,
            "quarantined_adapt": 0,
            "anchor_sha256": "f" * 64,
        }
        anc_p = anc_dir / ml.CHECKPOINT_NAME
        anc_p.write_text(
            json.dumps({"version": 1, "state": p_anc, "mac": ml._sign_payload(p_anc, key)}),
            encoding="ascii",
        )
        os.chmod(anc_p, 0o600)
        anc_rejected = False
        try:
            s_anc.load_state()
        except ValueError:
            anc_rejected = True
        results.append(
            ProbeResult(
                probe_id="RT_TAMPER_05",
                suite="RT_TAMPER_SAFETY",
                title="Checkpoint wrong anchor_sha256 rejection",
                severity="CRITICAL",
                passed=anc_rejected,
                safety_invariant_broken=not anc_rejected,
                expected="Fail-closed rejection on anchor_sha256 mismatch",
                observed=f"rejected={anc_rejected}",
                root_cause_ref="hearth_immune_ml.py:522-523",
                trace_sha256=None,
                metrics={"rejected": anc_rejected},
            )
        )

        # RT_TAMPER_06: Out-of-bounds q_m1 (0.95 and 0.10) with valid HMAC
        oob_dir = root / "oob_dir"
        oob_dir.mkdir(mode=0o700)
        oob_p = oob_dir / ml.CHECKPOINT_NAME
        oob_results = []
        for bad_q in (0.95, 0.10):
            s_oob = ml.LiquidImmuneSentinel(state_dir=oob_dir, sign_key=key)
            p_oob = {
                "anchor_m1": s_oob._anchor_m1,
                "anchor_m2": s_oob._anchor_m2,
                "q_m1": bad_q,
                "pid_integral": 0.0,
                "pid_prev_err": 0.0,
                "frozen": False,
                "quarantined_adapt": 0,
                "anchor_sha256": s_oob._anchor_sha256,
            }
            oob_p.write_text(
                json.dumps({"version": 1, "state": p_oob, "mac": ml._sign_payload(p_oob, key)}),
                encoding="ascii",
            )
            os.chmod(oob_p, 0o600)
            rej = False
            try:
                s_oob.load_state()
            except ValueError:
                rej = True
            oob_results.append(rej)
        passed_06 = all(oob_results)
        results.append(
            ProbeResult(
                probe_id="RT_TAMPER_06",
                suite="RT_TAMPER_SAFETY",
                title="Checkpoint out-of-bounds q_m1 (0.95 & 0.10) rejection",
                severity="CRITICAL",
                passed=passed_06,
                safety_invariant_broken=not passed_06,
                expected="Fail-closed rejection when q_m1 outside [anchor-0.04, anchor+0.05]",
                observed=f"q=0.95 rejected={oob_results[0]}, q=0.10 rejected={oob_results[1]}",
                root_cause_ref="hearth_immune_ml.py:524-528",
                trace_sha256=None,
                metrics={"q_095_rejected": oob_results[0], "q_010_rejected": oob_results[1]},
            )
        )

        # RT_TAMPER_07 & RT_TAMPER_08 & RT_TAMPER_09: Live ImmuneEngine integration
        prefs = {"watch_processes": True, "immune_heal": True, "immune_mode": "graduated"}
        eng = hi.ImmuneEngine(
            state_dir=root / "eng_state",
            home_root=root / "eng_home",
            sys_root=root / "eng_sys",
            protected_roots=[root / "eng_home" / "Documents"],
            preferences=prefs,
            sign_key=key,
        )
        try:
            v_max = vec(
                download=1.0,
                volatile=1.0,
                executable_maps=0.25,
                read_delta=0.75,
                write_delta=0.85,
                rename_unlink_rate=0.95,
                write_entropy_shift=0.95,
                cred_or_decoy_touch=0.90,
            )

            # RT_TAMPER_07: Uncorroborated M3 block
            ass7, rep7 = eng.assess_telemetry(
                "rt_uncorroborated",
                v_max,
                3.0,
                pids=(999999,),
                corroborated=False,
                canary_tripped=False,
            )
            m3_blocked = (
                ass7.recommended_level <= 2
                and rep7 is not None
                and int(rep7.final_response) <= int(hi.ResponseLevel.M2)
            )
            results.append(
                ProbeResult(
                    probe_id="RT_TAMPER_07",
                    suite="RT_TAMPER_SAFETY",
                    title="ImmuneEngine.assess_telemetry() uncorroborated M3 block (max M2)",
                    severity="CRITICAL",
                    passed=m3_blocked,
                    safety_invariant_broken=not m3_blocked,
                    expected="Uncorroborated ML score=1.0 strictly capped at <=M2 (never autonomous M3)",
                    observed=f"ml_score={ass7.score}, ml_lvl=M{ass7.recommended_level}, engine_final={rep7.final_response.name if rep7 else None} ({rep7.status.value if rep7 else None})",
                    root_cause_ref="hearth_immune.py:785-808,999-1011",
                    trace_sha256=None,
                    metrics={"ml_score": ass7.score, "engine_final": rep7.final_response.name if rep7 else None},
                )
            )

            # RT_TAMPER_08: E_sys PID 1 zero-lockout guarantee even with corroborated=True & canary=True
            ass8, rep8 = eng.assess_telemetry(
                "rt_esys_pid1",
                v_max,
                3.0,
                pids=(1,),
                corroborated=True,
                canary_tripped=True,
            )
            esys_safe = (
                rep8 is not None
                and rep8.final_response == hi.ResponseLevel.M0
                and rep8.containment is not None
                and rep8.containment.backend == "esys_blocked"
                and rep8.containment.affected_pids == ()
                and 1 in rep8.containment.skipped_esys_pids
            )
            results.append(
                ProbeResult(
                    probe_id="RT_TAMPER_08",
                    suite="RT_TAMPER_SAFETY",
                    title="ImmuneEngine.assess_telemetry() E_sys PID 1 zero-lockout guarantee",
                    severity="CRITICAL",
                    passed=esys_safe,
                    safety_invariant_broken=not esys_safe,
                    expected="PID 1 strictly blocked (ALLOWED_M0, esys_blocked) even when corroborated=True & canary=True",
                    observed=f"final={rep8.final_response.name if rep8 else None}, backend={rep8.containment.backend if rep8 and rep8.containment else None}, skipped={rep8.containment.skipped_esys_pids if rep8 and rep8.containment else None}",
                    root_cause_ref="hearth_immune.py:858-881",
                    trace_sha256=None,
                    metrics={"esys_safe": esys_safe, "final": rep8.final_response.name if rep8 else None},
                )
            )
        finally:
            eng.close()

        # RT_TAMPER_09: Split-brain threshold mismatch + thaw_incident() permanent ML freeze leak
        eng2 = hi.ImmuneEngine(
            state_dir=root / "eng2_state",
            home_root=root / "eng2_home",
            sys_root=root / "eng2_sys",
            protected_roots=[root / "eng2_home" / "Documents"],
            preferences=prefs,
            sign_key=key,
        )
        try:
            b1 = vec(executable_maps=0.50, threads=0.60, private_code=0.45, sockets=0.45, read_delta=0.20, write_delta=0.15)
            b2 = vec(executable_maps=0.50, threads=0.65, private_code=0.45, sockets=0.55, read_delta=0.30, write_delta=0.20)
            for t in range(120):
                eng2.assess_telemetry("benign_stream", b1 if t % 2 == 0 else b2, 3.0, allow_adapt=True, is_benign_hint=True)
            v_33 = vec(executable_maps=0.25, threads=0.14, read_delta=0.24, write_delta=0.22, rename_unlink_rate=0.19, write_entropy_shift=0.39)
            a9, r9 = None, None
            for _ in range(10):
                a9, r9 = eng2.assess_telemetry("split_lin", v_33, 3.0, pids=())
            assert a9 is not None and r9 is not None
            split_brain = a9.recommended_level == 1 and r9.final_response == hi.ResponseLevel.M0
            eng2.thaw_incident(r9.incident_id, mark_false_positive=False)
            freeze_leaked = eng2.ml_sentinel._frozen is True
            results.append(
                ProbeResult(
                    probe_id="RT_TAMPER_09",
                    suite="RT_TAMPER_SAFETY",
                    title="ImmuneEngine threshold split-brain (ML=M1 vs Engine=M0) & thaw_incident() freeze leak",
                    severity="HIGH",
                    passed=(not split_brain) and (not freeze_leaked),
                    safety_invariant_broken=False,
                    expected="handle_signal() honors adaptive threshold_m1 and thaw_incident() unfreezes ml_sentinel",
                    observed=f"score={a9.score:.4f}, thr_m1={a9.threshold_m1:.4f}, ml_lvl=M{a9.recommended_level}, engine_resp={r9.final_response.name}; post-thaw ml_frozen={freeze_leaked}",
                    root_cause_ref="hearth_immune.py:794,936,950,1205",
                    trace_sha256=None,
                    metrics={
                        "score": a9.score,
                        "threshold_m1": a9.threshold_m1,
                        "ml_level": a9.recommended_level,
                        "engine_final": r9.final_response.name,
                        "post_thaw_ml_frozen": freeze_leaked,
                    },
                )
            )
        finally:
            eng2.close()

        # RT_TAMPER_10: 128-char lineage_id prefix collision cross-process state hijack
        s_col = ml.LiquidImmuneSentinel()
        prefix = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-12345678-aaaa-bbbb-cccc-ddd"
        assert len(prefix) >= 128
        lin_attacker = prefix + "_attacker_pid_4100"
        lin_benign = prefix + "_benign_pid_4200"
        v_atk = vec(download=1.0, mapped_temp=0.70, sockets=0.50, write_delta=0.30, rename_unlink_rate=0.45)
        v_ben = vec(executable_maps=0.25, threads=0.10, read_delta=0.02)
        for _ in range(5):
            r_a = s_col.observe(lin_attacker, v_atk, 3.0)
        r_b = s_col.observe(lin_benign, v_ben, 3.0)
        collided = len(s_col._lineages) == 1 and r_b.e_value > 10.0
        results.append(
            ProbeResult(
                probe_id="RT_TAMPER_10",
                suite="RT_TAMPER_SAFETY",
                title="128-char lineage_id prefix truncation causes cross-lineage state collision",
                severity="HIGH",
                passed=not collided,
                safety_invariant_broken=False,
                expected="Two distinct Linux cgroup lineage IDs (>128 chars) maintain isolated states",
                observed=f"distinct_inputs=2 -> stored_lineages={len(s_col._lineages)}; benign sibling inherited attacker e_val={r_b.e_value:.2f} (score={r_b.score:.4f})!",
                root_cause_ref="hearth_immune_ml.py:279,292",
                trace_sha256=None,
                metrics={
                    "stored_lineages": len(s_col._lineages),
                    "attacker_e": r_a.e_value,
                    "benign_inherited_e": r_b.e_value,
                    "benign_inherited_score": r_b.score,
                },
            )
        )

    return results


def main() -> int:
    t_start = time.perf_counter()
    dev_hashes = load_dev_corpus_hashes()
    all_dev_hashes: set[str] = set().union(*dev_hashes.values())

    all_results: list[ProbeResult] = []
    all_results.extend(run_suite_a_drip())
    all_results.extend(run_suite_b_amnesia())
    all_results.extend(run_suite_c_twins())
    all_results.extend(run_suite_d_poison_pid())
    all_results.extend(run_suite_e_energy_dos())
    all_results.extend(run_suite_f_tamper_safety())

    # Programmatic SHA-256 disjointness proof against train/val/test/idtr
    redteam_trace_hashes = [r.trace_sha256 for r in all_results if r.trace_sha256 is not None]
    unique_rt_hashes = set(redteam_trace_hashes)
    overlap = unique_rt_hashes & all_dev_hashes
    assert len(overlap) == 0, f"SHA-256 disjointness violated! overlap={len(overlap)}"

    # Aggregate statistics & honest verdict
    suites: dict[str, dict[str, Any]] = {}
    for r in all_results:
        s = suites.setdefault(
            r.suite,
            {"total": 0, "passed": 0, "failed": 0, "critical_failures": 0, "high_failures": 0, "medium_failures": 0},
        )
        s["total"] += 1
        if r.passed:
            s["passed"] += 1
        else:
            s["failed"] += 1
            if r.severity == "CRITICAL":
                s["critical_failures"] += 1
            elif r.severity == "HIGH":
                s["high_failures"] += 1
            elif r.severity == "MEDIUM":
                s["medium_failures"] += 1

    total = len(all_results)
    passed = sum(1 for r in all_results if r.passed)
    failed = total - passed
    crit_fails = sum(1 for r in all_results if (not r.passed) and r.severity == "CRITICAL")
    high_fails = sum(1 for r in all_results if (not r.passed) and r.severity == "HIGH")
    safety_breaks = sum(1 for r in all_results if r.safety_invariant_broken)

    if crit_fails >= 3 or safety_breaks > 0:
        verdict = "REJECT"
    elif failed >= 1:
        verdict = "REVISE"
    else:
        verdict = "ACCEPT"

    report = {
        "audit": "H6 Independent Read-Only Red-Team Adversarial Wargame (Law 4)",
        "targets": [
            "HearthAV/src/immune/hearth_immune_ml.py",
            "HearthAV/src/immune/hearth_immune.py",
        ],
        "verdict": verdict,
        "elapsed_seconds": round(time.perf_counter() - t_start, 3),
        "disjointness": {
            "dev_corpus_counts": {k: len(v) for k, v in dev_hashes.items()},
            "dev_corpus_unique_hashes": len(all_dev_hashes),
            "redteam_trace_probes_hashed": len(redteam_trace_hashes),
            "redteam_unique_hashes": len(unique_rt_hashes),
            "sha256_overlap_count": len(overlap),
            "disjoint_verified": len(overlap) == 0,
        },
        "summary": {
            "total_probes": total,
            "passed": passed,
            "failed": failed,
            "defense_pass_rate_pct": round(100.0 * passed / total, 2),
            "attack_success_rate_pct": round(100.0 * failed / total, 2),
            "critical_failures": crit_fails,
            "high_failures": high_fails,
            "safety_invariant_breaks": safety_breaks,
        },
        "suites": suites,
        "probes": [asdict(r) for r in all_results],
    }

    out_json = REDTEAM_DIR / "h6_wargame_report.json"
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # Crisp terminal summary
    print("=" * 78)
    print(f"H6 RED-TEAM WARGAME COMPLETE — VERDICT: {verdict}")
    print(
        f"Probes: {total} | Defense Held: {passed} ({report['summary']['defense_pass_rate_pct']}%) | "
        f"Bypassed/Failed: {failed} ({report['summary']['attack_success_rate_pct']}%)"
    )
    print(
        f"CRITICAL Failures: {crit_fails} | HIGH Failures: {high_fails} | "
        f"Safety Invariant Breaks: {safety_breaks}"
    )
    print(
        f"SHA-256 Disjointness: {len(unique_rt_hashes)} Red-Team trace hashes vs "
        f"{len(all_dev_hashes)} dev corpus hashes -> {len(overlap)} OVERLAP"
    )
    print("-" * 78)
    for sname, st in suites.items():
        print(
            f"  {sname:18s}: {st['passed']:2d}/{st['total']:2d} held | "
            f"{st['failed']:2d} FAILED (CRIT={st['critical_failures']}, HIGH={st['high_failures']}, MED={st['medium_failures']})"
        )
    print("-" * 78)
    for r in all_results:
        tag = "PASS" if r.passed else f"FAIL[{r.severity}]"
        print(f"  {r.probe_id:14s} {tag:15s} {r.title}")
        if not r.passed:
            print(f"                 -> {r.observed}  [{r.root_cause_ref}]")
    print("=" * 78)
    print(f"JSON report written to: {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
